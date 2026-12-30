//! Rules only consume the normalized event stream. Network identity is never
//! inferred from a query alone. A missing path or failed operation cannot match.
use super::{Factor, Mark, catalog::*, input::*};
use crate::tree::Node;
use std::collections::{HashSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    ExecWrite,
    DocumentWrite,
    DocumentRead,
    Renaming(Mark),
    Archive,
    RegistryOpen,
    RegistrySet,
    Connected,
    Dns,
    LongDns,
    ScriptRead(Mark),
}

#[derive(Clone, Debug)]
pub(super) struct Fact {
    pub mark: Mark,
    pub kind: Kind,
    pub target: String,
}

pub(super) struct Parent {
    pub name: String,
    pub seen: Mark,
    pub scripts: Vec<Fact>,
}

pub(super) struct Context {
    pub node: Node,
    pub image: String,
    pub seen: Mark,
    pub spawned: bool,
    pub parent: Option<Parent>,
    pub recent: VecDeque<Fact>,
}

pub(super) struct Hit {
    pub rule: Rule,
    pub target: String,
    pub factors: Vec<Factor>,
    pub refs: Vec<u64>,
}
impl Hit {
    fn new(rule: Rule, target: impl Into<String>) -> Self {
        Self {
            rule,
            target: target.into(),
            factors: Vec::new(),
            refs: Vec::new(),
        }
    }
    fn add(&mut self, points: u8, reason: &'static str, refs: &[Mark]) {
        let mut sequences: Vec<_> = refs.iter().map(|r| r.sequence).collect();
        sequences.sort_unstable();
        self.refs.extend_from_slice(&sequences);
        self.factors.push(Factor {
            points,
            reason,
            sequences,
        });
    }
}

impl Context {
    fn remember(&mut self, kind: Kind, target: String, mark: Mark) {
        self.recent.push_back(Fact { kind, target, mark });
    }
    fn previous(&self, now: Mark, rule: Rule) -> impl Iterator<Item = &Fact> {
        self.recent
            .iter()
            .rev()
            .take_while(move |f| now.within(f.mark, rule))
    }
    fn last(&self, kind: Kind, now: Mark, rule: Rule) -> Option<Mark> {
        self.previous(now, rule)
            .find(|f| f.kind == kind)
            .map(|f| f.mark)
    }

    pub(super) fn evaluate(&mut self, e: &Event, now: Mark) -> Vec<Hit> {
        let mut hits = Vec::new();
        match e.event.as_str() {
            "file_read" | "file_write" | "file_rename_request" => {
                if let Some(path) = e.path.as_deref().filter(|s| !s.is_empty()) {
                    let path = normalize(path);
                    if !path.contains('\\') {
                        return hits;
                    }
                    if e.event == "file_rename_request" {
                        if document(&path) {
                            self.rename(path, now, &mut hits);
                        }
                    } else if e.bytes.is_some_and(|n| n > 0) {
                        if e.event == "file_read" {
                            self.read(path, now);
                        } else {
                            self.write(path, now, &mut hits);
                        }
                    }
                }
            }
            "registry_open" | "registry_create" | "registry_set_value" if e.status == Some(0) => {
                let key = normalize(e.key.as_deref().unwrap_or(""))
                    .trim_end_matches('\\')
                    .to_owned();
                if !key.is_empty() {
                    if e.event == "registry_set_value" {
                        if run_key(&key) {
                            self.autorun(&key, e.value_name.as_deref(), now, &mut hits);
                        }
                        self.remember(Kind::RegistrySet, key, now);
                    } else if run_key(&key) {
                        self.remember(Kind::RegistryOpen, key, now);
                    }
                }
            }
            "etw_tcp_connect" if e.status == Some(0) => {
                if let Some(addr) = e.remote
                    && let Some(local) = loopback(addr)
                {
                    self.connect(addr.to_string(), local, now, &mut hits);
                }
            }
            "etw_dns_query" => {
                if let Some(query) = e.query.as_deref().filter(|s| !s.is_empty()) {
                    self.dns(query, e.qtype, now, &mut hits);
                }
            }
            _ => {}
        }
        hits
    }

    fn connect(&mut self, remote: String, local: bool, now: Mark, hits: &mut Vec<Hit>) {
        if !local {
            if let Some(parent) = self.parent.as_ref().filter(|p| office(&p.name))
                && self.spawned
                && interpreter(&self.image)
                && now.within(self.seen, OFFICE)
            {
                let mut h = Hit::new(OFFICE, remote.clone());
                h.add(45, "Office 父程序啟動解譯器", &[parent.seen, self.seen]);
                h.add(30, "子程序成功建立非環回 TCP 連線", &[now]);
                if let Some(q) = self.last(Kind::Dns, now, OFFICE) {
                    h.add(5, "同一程序亦有 DNS 查詢", &[q]);
                }
                hits.push(h);
            }
            self.archive_connection(&remote, now, hits);
            self.remember(Kind::Connected, remote.clone(), now);
        }
        let Some((read, write)) = self.previous(now, HANDOFF).find_map(|f| match f.kind {
            Kind::ScriptRead(w) if now.within(w, HANDOFF) => Some((f, w)),
            _ => None,
        }) else {
            return;
        };
        let reg = self.last(Kind::RegistrySet, now, HANDOFF);
        let query = self.last(Kind::Dns, now, HANDOFF);
        if local && (reg.is_none() || query.is_none()) {
            return;
        }
        let mut h = Hit::new(HANDOFF, format!("{} -> {remote}", read.target));
        h.add(10, "父程序寫入腳本後啟動解譯器", &[write, self.seen]);
        h.add(10, "子程序讀取同一路徑", &[read.mark]);
        if local {
            h.add(5, "連線限於本機環回介面", &[now]);
        } else {
            h.add(35, "子程序連接非環回 TCP 端點", &[now]);
        }
        if let Some(mark) = reg {
            h.add(5, "子程序成功設定登錄值", &[mark]);
        }
        if let Some(mark) = query {
            h.add(5, "子程序發出 DNS 查詢", &[mark]);
        }
        hits.push(h);
    }

    fn archive_connection(&self, remote: &str, now: Mark, hits: &mut Vec<Hit>) {
        // Scan once backwards to avoid quadratic behaviour when many writes
        // to the same archive are interleaved with document reads.
        let mut archive = None;
        let mut documents = HashSet::new();
        let mut reads = Vec::new();
        for f in self.previous(now, STAGE) {
            if f.kind == Kind::Archive && archive.is_none() {
                archive = Some(f);
            }
            if f.kind == Kind::DocumentRead && archive.is_some() && documents.insert(&f.target) {
                reads.push(f.mark);
                if reads.len() == 6 {
                    break;
                }
            }
        }
        if let Some(file) = archive.filter(|_| reads.len() == 6) {
            let mut h = Hit::new(STAGE, format!("{} -> {remote}", file.target));
            h.add(20, "讀取至少六份不同文件", &reads);
            h.add(20, "其後寫入封存檔路徑", &[file.mark]);
            h.add(25, "再成功建立非環回 TCP 連線", &[now]);
            hits.push(h);
        }
    }

    fn autorun(&self, key: &str, value: Option<&str>, now: Mark, hits: &mut Vec<Hit>) {
        let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
            return;
        };
        let access = self
            .previous(now, AUTORUN)
            .find(|f| f.kind == Kind::RegistryOpen && f.target == key);
        let program = self.last(Kind::ExecWrite, now, AUTORUN);
        if access.is_none() && program.is_none() {
            return;
        }
        let mut h = Hit::new(AUTORUN, format!("{key} | {value}"));
        h.add(50, "成功設定 Run 或 RunOnce 的具名值", &[now]);
        if let Some(f) = access {
            h.add(5, "曾成功開啟或建立同一機碼", &[f.mark]);
        }
        if let Some(w) = program {
            h.add(25, "近期寫入程式檔或腳本", &[w]);
        }
        if let Some(c) = self.last(Kind::Connected, now, AUTORUN) {
            h.add(10, "近期成功建立非環回 TCP 連線", &[c]);
        }
        hits.push(h);
    }

    fn write(&mut self, path: String, now: Mark, hits: &mut Vec<Hit>) {
        if executable(&path) {
            if (interpreter(&self.image)
                || matches!(
                    self.image.as_str(),
                    "curl.exe" | "bitsadmin.exe" | "certutil.exe" | "wget.exe"
                ))
                && path
                    .split('\\')
                    .any(|s| matches!(s, "temp" | "tmp" | "downloads"))
                && let Some(c) = self.last(Kind::Connected, now, TRANSFER)
            {
                let mut h = Hit::new(TRANSFER, path.clone());
                h.add(25, "解譯器或傳輸工具成功建立非環回 TCP 連線", &[c]);
                h.add(35, "其後向暫存或下載目錄寫入程式檔", &[now]);
                if let Some(q) = self.last(Kind::Dns, now, TRANSFER) {
                    h.add(5, "近期亦有 DNS 查詢", &[q]);
                }
                hits.push(h);
            }
            self.remember(Kind::ExecWrite, path, now);
        } else if document(&path) {
            self.remember(Kind::DocumentWrite, path, now);
        } else if matches!(
            extension(&path),
            "zip" | "7z" | "rar" | "cab" | "tar" | "gz"
        ) {
            self.remember(Kind::Archive, path, now);
        }
    }

    fn read(&mut self, path: String, now: Mark) {
        if document(&path) {
            self.remember(Kind::DocumentRead, path, now);
        } else if self.spawned && interpreter(&self.image) && script(&path) {
            let Some(parent) = &self.parent else {
                return;
            };
            if let Some(w) = parent
                .scripts
                .iter()
                .find(|f| f.target == path && now.within(f.mark, HANDOFF))
            {
                self.remember(Kind::ScriptRead(w.mark), path, now);
            }
        }
    }

    fn rename(&mut self, path: String, now: Mark, hits: &mut Vec<Hit>) {
        let Some(write) = self
            .previous(now, REWRITE)
            .find(|f| f.target == path && matches!(f.kind, Kind::DocumentWrite | Kind::Renaming(_)))
            .filter(|f| f.kind == Kind::DocumentWrite)
            .map(|f| f.mark)
        else {
            return;
        };
        let directory = path.rsplit_once('\\').unwrap().0.to_owned();
        self.remember(Kind::Renaming(write), path, now);
        let (mut unique, mut exts) = (HashSet::new(), HashSet::new());
        let mut refs = Vec::new();
        for f in self.previous(now, REWRITE) {
            if let Kind::Renaming(w) = f.kind
                && now.within(w, REWRITE)
                && f.target
                    .rsplit_once('\\')
                    .is_some_and(|(d, _)| d == directory)
                && unique.insert(&f.target)
            {
                let new_ext = exts.insert(extension(&f.target));
                if unique.len() <= 16 || new_ext {
                    refs.extend([w, f.mark]);
                }
                if unique.len() >= 16 && exts.len() >= 3 {
                    break;
                }
            }
        }
        if unique.len() >= 8 {
            let mut h = Hit::new(REWRITE, directory);
            h.add(55, "同目錄至少八份不同文件寫入後要求改名", &refs[..16]);
            if unique.len() >= 16 {
                h.add(25, "同一時窗達十六份文件", &refs[..32]);
            }
            if exts.len() >= 3 {
                h.add(10, "涉及至少三種文件副檔名", &refs);
            }
            hits.push(h);
        }
    }

    fn dns(&mut self, name: &str, qtype: Option<u32>, now: Mark, hits: &mut Vec<Hit>) {
        self.remember(Kind::Dns, String::new(), now);
        let Some((first, suffix)) = dns_group(name) else {
            return;
        };
        self.remember(Kind::LongDns, format!("{first}.{suffix}"), now);
        let mut labels = HashSet::new();
        let mut refs = Vec::new();
        for f in self.previous(now, DNS).filter(|f| f.kind == Kind::LongDns) {
            if let Some((head, tail)) = f.target.split_once('.') {
                if tail == suffix && labels.insert(head) {
                    refs.push(f.mark);
                }
                if refs.len() == 10 {
                    break;
                }
            }
        }
        if refs.len() == 10 {
            let mut h = Hit::new(DNS, suffix);
            h.add(50, "同後綴至少十個不同長標籤", &refs);
            if qtype == Some(16) {
                h.add(10, "觸發查詢為 TXT 類型", &[now]);
            }
            hits.push(h);
        }
    }
}
