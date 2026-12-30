//! A deliberately closed, single-event Sigma profile. The YAML never becomes
//! executable SQL, JavaScript or user-supplied regular expressions.
use super::{
    Level,
    condition::{self, Expr, Truth, combine},
    fields::{self, Fields},
    indicator::Network,
    yaml,
};
use crate::store::invalid;
use regex::{Regex, RegexBuilder};
use serde_json::Value;
use std::io;

enum Test {
    Glob(Regex),
    Cidr(Network),
}
struct Predicate {
    key: String,
    all: bool,
    tests: Vec<Test>,
}
type Selection = Vec<Vec<Predicate>>;

pub(super) struct Rule {
    pub id: String,
    pub title: String,
    pub source: String,
    pub category: String,
    pub level: Level,
    pub tags: Vec<String>,
    pub sha256: String,
    selections: Vec<Selection>,
    names: Vec<String>,
    condition: Expr,
}

fn pattern(s: &str, mode: &str, cased: bool) -> io::Result<Test> {
    if mode == "cidr" {
        return Ok(Test::Cidr(Network::parse(s)?));
    }
    let mut buf = String::new();
    let mut re = String::new();
    if !matches!(mode, "contains" | "endswith") {
        re.push_str(r"\A")
    }
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('*' | '?' | '\\' | '%')) => {
                buf.push(chars.next().unwrap())
            }
            '*' | '?' => {
                re.push_str(&regex::escape(&buf));
                buf.clear();
                re.push_str(if c == '*' { ".*" } else { "." });
            }
            _ => buf.push(c),
        }
    }
    re.push_str(&regex::escape(&buf));
    if !matches!(mode, "contains" | "startswith") {
        re.push_str(r"\z")
    }
    RegexBuilder::new(&re)
        .case_insensitive(!cased)
        .dot_matches_new_line(true)
        .size_limit(128 * 1024)
        .dfa_size_limit(32 * 1024)
        .build()
        .map(Test::Glob)
        .map_err(|_| invalid("通配符組合超過配對限制。"))
}

impl Predicate {
    fn parse(category: &str, field: &str, v: &Value, budget: &mut usize) -> io::Result<Self> {
        let mut parts = field.split('|');
        let key = parts.next().unwrap_or_default();
        if !fields::supports(category, key) {
            return Err(invalid(&format!("此來源 {category} 不支援欄位 {key}。")));
        }
        let (mut mode, mut all, mut cased) = ("", false, false);
        for modifier in parts {
            match modifier {
                "all" if !all => all = true,
                "cased" if !cased => cased = true,
                "contains" | "startswith" | "endswith" | "cidr" if mode.is_empty() => {
                    mode = modifier
                }
                _ => return Err(invalid(&format!("不支援或重複的修飾符 {modifier}。"))),
            }
        }
        if mode == "cidr" && (cased || !matches!(key, "SourceIp" | "DestinationIp")) {
            return Err(invalid("cidr 只適用於 SourceIp 或 DestinationIp。"));
        }
        let values = v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice);
        if values.is_empty() || values.len() > 64 || all && values.len() < 2 {
            return Err(invalid("每個欄位需要 1 至 64 個值，all 至少需要兩個。"));
        }
        let mut tests = vec![];
        for val in values {
            *budget = budget
                .checked_sub(1)
                .ok_or_else(|| invalid("規則包合共最多 512 個配對值。"))?;
            let s = val
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
                .ok_or_else(|| {
                    invalid("欄位值必須為非空單行純量，最多 512 bytes，不支援 null。")
                })?;
            // The host only collects a basename. A component boundary plus
            // one literal filename is equivalent to an exact basename match.
            if key == "Image" && s.contains(['\\', '/', ':']) {
                let Some(name) = s.strip_prefix(['\\', '/']).filter(|n| {
                    mode == "endswith" && !n.is_empty() && !n.contains(['\\', '/', ':', '*', '?'])
                }) else {
                    return Err(invalid("Image 只有檔名，未收集完整程序路徑。"));
                };
                tests.push(pattern(name, "", cased)?)
            } else {
                tests.push(pattern(s, mode, cased)?)
            }
        }
        Ok(Self {
            key: key.into(),
            all,
            tests,
        })
    }
    fn eval(&self, fields: &Fields) -> Truth {
        let s = fields.get(self.key.as_str())?;
        combine(
            self.all,
            self.tests.iter().map(|t| {
                Some(match t {
                    Test::Glob(r) => r.is_match(s),
                    Test::Cidr(c) => c.contains(s),
                })
            }),
        )
    }
}

fn selection(category: &str, value: &Value, budget: &mut usize) -> io::Result<Selection> {
    let entries = value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice);
    if entries.is_empty() || entries.len() > 32 {
        return Err(invalid("每組選擇條件需要 1 至 32 個欄位組合。"));
    }
    entries
        .iter()
        .map(|entry| {
            let map = entry
                .as_object()
                .filter(|m| !m.is_empty())
                .ok_or_else(|| invalid("只支援有欄位名稱的選擇條件或其清單。"))?;
            map.iter()
                .map(|(k, v)| Predicate::parse(category, k, v, budget))
                .collect()
        })
        .collect()
}

fn scalar(v: &Value, limit: usize) -> io::Result<&str> {
    v.as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= limit && !s.chars().any(char::is_control))
        .ok_or_else(|| invalid("請核對規則的 title、id、author、tags、level 及 logsource。"))
}

impl Rule {
    pub fn parse(text: &str, budget: &mut usize) -> io::Result<Self> {
        let doc = yaml::parse(text)?;
        let root = doc
            .as_object()
            .ok_or_else(|| invalid("需要單一 Sigma YAML 規則。"))?;
        for key in root.keys() {
            if !matches!(
                key.as_str(),
                "title"
                    | "id"
                    | "related"
                    | "name"
                    | "status"
                    | "description"
                    | "license"
                    | "author"
                    | "references"
                    | "date"
                    | "modified"
                    | "logsource"
                    | "detection"
                    | "fields"
                    | "falsepositives"
                    | "level"
                    | "tags"
            ) {
                return Err(invalid(&format!("不支援的 Sigma 根欄位 {key}。")));
            }
        }
        let title = scalar(&doc["title"], 256)?.to_owned();
        let sha256 = super::hash(text.as_bytes());
        let id = match root.get("id") {
            Some(v) => {
                let name = scalar(v, 64)?;
                if !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    return Err(invalid("規則 id 只可使用英數、連字號、句點和底線。"));
                }
                name.to_owned()
            }
            None => format!("sigma-{}", &sha256[..16]),
        };
        let source = root
            .get("author")
            .map(|v| scalar(v, 192))
            .transpose()?
            .unwrap_or("Sigma")
            .to_owned();
        let level = match root.get("level") {
            None => Level::Informational,
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
                invalid("level 需要 informational、low、medium、high 或 critical。")
            })?,
        };
        let mut tags = vec![];
        if let Some(v) = root.get("tags") {
            for tag in v
                .as_array()
                .filter(|a| a.len() <= 32)
                .ok_or_else(|| invalid("tags 必須是清單，最多 32 項。"))?
            {
                tags.push(scalar(tag, 96)?.to_owned())
            }
        }
        let log = &doc["logsource"];
        if !log.as_object().is_some_and(|m| {
            m.keys()
                .all(|k| matches!(k.as_str(), "category" | "product" | "definition"))
        }) || log.get("product").is_some_and(|p| p != "windows")
        {
            return Err(invalid(
                "只支援 Windows 事件類別，不支援指定 service 或其他產品。",
            ));
        }
        let category = scalar(&log["category"], 48)?;
        if !fields::CATEGORIES.contains(&category) {
            return Err(invalid(&format!("未支援 logsource.category {category}。")));
        }
        let detection = doc["detection"]
            .as_object()
            .filter(|m| (2..=33).contains(&m.len()))
            .ok_or_else(|| invalid("detection 需要 condition 和 1 至 32 組選擇條件。"))?;
        let mut selections = Vec::new();
        let mut names = Vec::new();
        for (name, v) in detection {
            if name == "condition" {
                continue;
            }
            if !condition::name_ok(name) {
                return Err(invalid(&format!("無效或不支援的選擇條件 {name}。")));
            }
            selections.push(selection(category, v, budget)?);
            names.push(name.clone());
        }
        let cond = detection
            .get("condition")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("需要單一 condition 表達式。"))?;
        let condition =
            condition::parse(cond, &names.iter().map(String::as_str).collect::<Vec<_>>())?;
        Ok(Self {
            id,
            title,
            source,
            level,
            category: category.into(),
            selections,
            names,
            condition,
            tags,
            sha256,
        })
    }

    pub fn eval(&self, fields: &Fields) -> (Truth, String) {
        let mut values = [None; 32];
        for (i, alternatives) in self.selections.iter().enumerate() {
            values[i] = combine(
                false,
                alternatives
                    .iter()
                    .map(|and| combine(true, and.iter().map(|term| term.eval(fields)))),
            );
        }
        let matched = self.condition.eval(&values);
        let label = if matched == Some(true) {
            // Retain the true selections, while preserving negative-only hits.
            self.names
                .iter()
                .enumerate()
                .filter(|(i, _)| values[*i] == Some(true))
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            String::new()
        };
        (matched, label)
    }
}
