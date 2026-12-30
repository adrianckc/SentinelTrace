//! Explicit local intelligence packs. Matches are a separate review layer;
//! they never edit a recording, an alert disposition or a baseline.
mod condition;
mod fields;
mod indicator;
mod scan;
mod sigma;
#[cfg(test)]
mod tests;
mod watch;
mod yaml;

use crate::{detection::policy::now_s, reputation, store::invalid};
pub use indicator::Indicator;
use indicator::{Index, yes};
pub(crate) use scan::Scan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sigma::Rule;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Write},
    path::Path,
};
pub use watch::Watch;

const MAX_BYTES: usize = 384 * 1024;
const SCHEMA: &str = "sentineltrace.intel.v1";

fn hash(s: &[u8]) -> String {
    format!("{:x}", Sha256::digest(s))
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    #[serde(default)]
    indicators: Vec<Indicator>,
    #[serde(default)]
    rules: Vec<Source>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    #[serde(default = "yes")]
    enabled: bool,
    yaml: String,
}

pub struct Pack {
    doc: Document,
    index: Index,
    rules: Vec<Rule>,
    pub sha256: String,
}

impl Pack {
    pub fn load(path: &Path) -> io::Result<Self> {
        let (_, _, bytes) = reputation::read_local(path, MAX_BYTES as u64)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| invalid("請選擇 UTF-8 JSON、CSV、YAML 或 YML 檔案。"))?
            .trim_start_matches('\u{feff}');
        let pack = match path
            .extension()
            .and_then(|x| x.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("yml" | "yaml") => Self::from_yaml(text),
            Some("json") => Self::from_json(text),
            Some("csv") => Self::from_csv(text),
            _ => Err(invalid(
                "請選擇 JSON 情報包、CSV 清單或單一 YAML／YML 規則。",
            )),
        }?;
        if pack.empty() {
            return Err(invalid("情報檔案內沒有 IOC 或 Sigma 規則。"));
        }
        Ok(pack)
    }
    pub fn merged(&self, other: Self) -> io::Result<Self> {
        let mut combined = self.doc.clone();
        combined.indicators.extend(other.doc.indicators);
        combined.rules.extend(other.doc.rules);
        Self::compile(combined)
    }
    pub fn example() -> io::Result<Self> {
        Self::from_json(include_str!("../../Example-intel.json"))
    }
    fn from_csv(text: &str) -> io::Result<Self> {
        let mut reader = csv::ReaderBuilder::new().from_reader(text.as_bytes());
        let mut indicators = vec![];
        for (n, entry) in reader.deserialize::<Indicator>().enumerate() {
            if n >= 1000 {
                return Err(invalid("CSV 最多 1,000 項 IOC。"));
            }
            indicators.push(entry.map_err(|_| {
                invalid(&format!(
                    "CSV 第 {} 項格式錯誤。請核對欄名、數值及欄位數量。",
                    n + 1
                ))
            })?);
        }
        Self::compile(Document {
            schema: SCHEMA.into(),
            indicators,
            rules: vec![],
        })
    }
    pub fn from_json(text: &str) -> io::Result<Self> {
        if text.len() > MAX_BYTES {
            return Err(invalid("情報包超過 384 KiB。"));
        }
        let doc = serde_json::from_str(text).map_err(|e| {
            invalid(&format!(
                "情報包 JSON 第 {} 行第 {} 欄格式錯誤。",
                e.line(),
                e.column()
            ))
        })?;
        Self::compile(doc)
    }
    pub fn from_yaml(text: &str) -> io::Result<Self> {
        Self::compile(Document {
            schema: SCHEMA.into(),
            indicators: vec![],
            rules: vec![Source {
                enabled: true,
                yaml: text.to_owned(),
            }],
        })
    }
    fn compile(mut doc: Document) -> io::Result<Self> {
        if doc.schema != SCHEMA || doc.indicators.len() > 1000 || doc.rules.len() > 32 {
            return Err(invalid(
                "需要 sentineltrace.intel.v1，最多 1,000 項 IOC 和 32 條 Sigma 規則。",
            ));
        }
        let mut index = Index::default();
        let mut ids = HashSet::new();
        for (i, item) in doc.indicators.iter_mut().enumerate() {
            item.validate()
                .and_then(|_| index.insert(i, item))
                .map_err(|e| invalid(&format!("IOC #{}　{e}", i + 1)))?;
            if !ids.insert(item.id.to_ascii_lowercase()) {
                return Err(invalid("情報編號重複。"));
            }
        }
        let mut rules = Vec::new();
        let mut budget = 512;
        let mut hashes = HashSet::new();
        for (i, entry) in doc.rules.iter_mut().enumerate() {
            entry.yaml = entry
                .yaml
                .trim_start_matches('\u{feff}')
                .replace("\r\n", "\n");
            let rule = Rule::parse(&entry.yaml, &mut budget)
                .map_err(|e| invalid(&format!("Sigma #{}　{e}", i + 1)))?;
            if !ids.insert(rule.id.to_ascii_lowercase()) || !hashes.insert(rule.sha256.clone()) {
                return Err(invalid("Sigma 編號或內容重複。"));
            }
            rules.push(rule)
        }
        let bytes = serde_json::to_vec(&doc)?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid("正規化後的情報包超過 384 KiB。"));
        }
        Ok(Self {
            doc,
            index,
            rules,
            sha256: hash(&bytes),
        })
    }
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("json"))
        {
            return Err(invalid("請選擇新的 JSON 檔案。"));
        }
        let mut file = File::create_new(path)?;
        file.write_all(&serde_json::to_vec(&self.doc)?)?;
        file.sync_all()
    }
    pub fn empty(&self) -> bool {
        self.rules.is_empty() && self.doc.indicators.is_empty()
    }
    fn summary_at(&self, now: u64) -> Value {
        let enabled = self.doc.indicators.iter().filter(|i| i.enabled);
        let expired = enabled.clone().filter(|i| i.expired(now)).count();
        let active = enabled.count() - expired;
        let sigma = self.doc.rules.iter().filter(|r| r.enabled).count();
        let disabled = self.doc.indicators.len() + self.rules.len() - active - expired - sigma;
        json!({"as_of_unix_s":now,"pack_sha256":self.sha256,"active_iocs":active,"active_rules":sigma,
            "disabled":disabled,"expired":expired})
    }
    pub fn describe(&self, include_document: bool) -> Value {
        let mut v = self.summary_at(now_s());
        v["rules"]=self.rules.iter().enumerate().map(|(i,r)|json!({"id":r.id,"title":r.title,"level":r.level,
            "category":r.category,"source":r.source,"tags":r.tags,"sha256":r.sha256,"enabled":self.doc.rules[i].enabled})).collect::<Vec<_>>().into();
        if include_document {
            v["document"] = json!(self.doc)
        }
        v
    }
    pub fn inspect(&self, assessment: &reputation::Assessment) -> Value {
        let mut scan = Scan::new(self);
        scan.assessment(None, assessment);
        scan.result()
    }
}
