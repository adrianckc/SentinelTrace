//! Manifest layouts of Microsoft-Windows-Kernel-{File,Registry,Process}.
//! No file contents, registry data or kernel object addresses leave this module.
use super::{Detail, TraceEvent, eq, number};
use crate::{
    model::Process,
    tree::{Node, older},
};
use serde::Serialize;
use std::collections::HashMap;
use windows_sys::{Win32::System::Diagnostics::Etw::*, core::GUID};

pub(super) const FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
pub(super) const REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
pub(super) const PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum Data {
    Life {
        exit_code: Option<u32>,
    },
    File {
        path: Option<String>,
        bytes: Option<u32>,
    },
    Registry {
        key: String,
        key_source: &'static str,
        value_name: Option<String>,
        status: u32,
    },
}

#[derive(Default)]
pub(super) struct Tracker {
    all: bool,
    active: HashMap<u32, Node>,
    since: HashMap<u32, i64>,
    keys: HashMap<u32, u64>,
    registry_keys: HashMap<(u32, u64), String>,
    files: HashMap<(u32, u64), String>,
}

fn large(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn wide(b: &[u8], at: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    for item in b.get(at..)?.as_chunks::<2>().0.iter().take(32768) {
        let unit = u16::from_le_bytes([item[0], item[1]]);
        if unit == 0 {
            return Some((String::from_utf16_lossy(&units), at + 2 * (units.len() + 1)));
        }
        units.push(unit);
    }
    None
}

fn object(b: &[u8], at: usize, p: usize) -> Option<u64> {
    if p == 8 {
        large(b, at)
    } else {
        Some(u64::from(number(b, at)?))
    }
}

impl Tracker {
    fn registry(&mut self, pid: u32, id: u16, p: usize, b: &[u8]) -> Option<(&'static str, Data)> {
        let obj = object(b, if id <= 2 { p } else { 0 }, p)?;
        let handle = (pid, obj);
        if id == 13 {
            self.registry_keys.remove(&handle);
            return None;
        }
        let status = number(b, if id <= 2 { 2 * p } else { p })?;
        let mut key_source = "event";
        let (event, mut key, value_name) = match id {
            1 | 2 => {
                let base_obj = object(b, 0, p)?;
                let (mut base, next) = wide(b, 2 * p + 8)?;
                let relative = wide(b, next)?.0;
                if base.is_empty() && !relative.starts_with('\\') {
                    if let Some(path) = self.registry_keys.get(&(pid, base_obj)) {
                        base = path.clone();
                        key_source = "base_object";
                    } else {
                        key_source = "relative";
                    }
                }
                let key = if base.is_empty() || relative.starts_with('\\') {
                    relative
                } else if relative.is_empty() {
                    base
                } else {
                    format!("{}\\{}", base.trim_end_matches('\\'), relative)
                };
                if status == 0 && obj != 0 {
                    self.registry_keys.remove(&handle);
                    if !key.is_empty() {
                        if self.registry_keys.len() >= 8192 {
                            self.registry_keys.clear();
                        }
                        self.registry_keys.insert(handle, key.clone());
                    }
                }
                (
                    if id == 1 {
                        "registry_create"
                    } else {
                        "registry_open"
                    },
                    key,
                    None,
                )
            }
            3 => ("registry_delete", wide(b, p + 4)?.0, None),
            5..=7 => {
                let (key, next) = wide(b, if id == 6 { p + 4 } else { p + 12 })?;
                // Deliberately stop after ValueName, before CapturedData / PreviousData.
                let name = wide(b, next)?.0;
                (
                    match id {
                        5 => "registry_set_value",
                        6 => "registry_delete_value",
                        _ => "registry_query_value",
                    },
                    key,
                    Some(name),
                )
            }
            _ => return None,
        };
        if key.is_empty() && id > 2 {
            if let Some(path) = self.registry_keys.get(&handle) {
                key = path.clone();
                key_source = "key_object";
            } else {
                key_source = "unresolved";
            }
        }
        if id == 3 && status == 0 {
            self.registry_keys.remove(&handle);
        }
        Some((
            event,
            Data::Registry {
                key,
                key_source,
                value_name,
                status,
            },
        ))
    }
}

fn start(b: &[u8], v: u8) -> Option<(Process, Option<u64>)> {
    let pid = number(b, 0)?;
    let (birth, parent_pid, parent_sequence, offset) = match v {
        0..=2 => (
            large(b, 4)?.to_string(),
            number(b, 12)?,
            None,
            if v == 0 { 20 } else { 24 },
        ),
        3 | 4 => {
            // A SID is an eight-byte prefix plus a variable number of subauthorities.
            let n = usize::from(*b.get(49)?);
            if n > 15 {
                return None;
            }
            (
                format!("seq:{}", large(b, 4)?),
                number(b, 20)?,
                Some(large(b, 24)?),
                56 + 4 * n,
            )
        }
        _ => return None,
    };
    let image = wide(b, offset)?.0;
    let name = image.rsplit('\\').next()?.to_owned();
    Some((
        Process {
            pid,
            parent_pid,
            name,
            birth: Some(birth),
        },
        parent_sequence,
    ))
}

// Only use the start key of a matching header PID. TCPIP may report events on
// a system thread for another process, so its payload takes precedence.
fn extended_key(record: &EVENT_RECORD) -> Option<u64> {
    if record.ExtendedData.is_null() {
        return None;
    }
    // SAFETY: the caller only passes the live OS record inside ProcessTrace.
    let items =
        unsafe { std::slice::from_raw_parts(record.ExtendedData, record.ExtendedDataCount.into()) };
    let item = items
        .iter()
        .find(|i| u32::from(i.ExtType) == EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY)?;
    if item.DataSize != 8 || item.DataPtr == 0 {
        return None;
    }
    let value = unsafe { (item.DataPtr as *const u64).read_unaligned() };
    (value != 0).then_some(value)
}

impl Tracker {
    pub(super) fn new(all: bool, nodes: &[Node], time: i64) -> Self {
        let mut t = Self {
            all,
            ..Default::default()
        };
        for n in nodes {
            if n.process.pid == std::process::id() {
                continue;
            }
            t.active.insert(n.process.pid, n.clone());
            t.since.insert(n.process.pid, time);
        }
        t
    }

    fn forget(&mut self, pid: u32) {
        if self.active.remove(&pid).is_some() {
            self.registry_keys.retain(|(owner, _), _| *owner != pid);
            self.files.retain(|(owner, _), _| *owner != pid);
            self.keys.remove(&pid);
            self.since.remove(&pid);
        }
    }
    fn lifecycle(&mut self, id: u16, v: u8, b: &[u8], time: i64) -> Option<TraceEvent> {
        let pid = number(b, 0)?;
        if pid == std::process::id() || self.since.get(&pid).is_some_and(|&t| t > time) {
            return None;
        }
        let (event, node, exit_code) = match id {
            1 => {
                let result = start(b, v);
                self.forget(pid);
                let (process, parent_seq) = result?;
                let parent = self.active.get(&process.parent_pid).filter(|n| {
                    if let Some(seq) = parent_seq.filter(|x| *x != 0) {
                        n.process.birth.as_deref() == Some(&format!("seq:{seq}"))
                    } else {
                        older(&n.process, &process)
                    }
                });
                if !self.all && parent.is_none() {
                    return None;
                }
                let node = Node {
                    process,
                    parent_birth: parent.and_then(|n| n.process.birth.clone()),
                    depth: parent.map_or(0, |n| n.depth + 1),
                };
                self.active.insert(pid, node.clone());
                self.since.insert(pid, time);
                ("process_start", node, None)
            }
            2 if v <= 2 => {
                let node = self.active.get(&pid)?.clone();
                let id = if v == 2 {
                    format!("seq:{}", large(b, 4)?)
                } else {
                    large(b, 4)?.to_string()
                };
                if node.process.birth.as_deref() != Some(&id) {
                    return None;
                }
                let code = number(b, if v == 2 { 28 } else { 20 })?;
                self.forget(pid);
                ("process_exit", node, Some(code))
            }
            _ => return None,
        };
        Some(TraceEvent {
            event,
            event_unix_us: time,
            pid,
            actor: Some(node),
            detail: Detail::Host(Data::Life { exit_code }),
        })
    }

    fn file(
        &mut self,
        id: u16,
        v: u8,
        p: usize,
        pid: u32,
        b: &[u8],
    ) -> Option<(&'static str, Data)> {
        if v > 1 || !matches!(id, 12 | 14 | 15 | 16 | 18 | 19 | 26 | 27 | 30) {
            return None;
        }
        let offset = if matches!(id, 15 | 16) { 8 } else { 0 };
        let field = offset + if v == 0 { 2 * p } else { p };
        let obj = object(b, field, p)?;
        let key = (pid, obj);
        let mut bytes = None;
        let (event, path) = match id {
            12 | 30 => {
                self.files.remove(&key);
                let path = wide(b, if v == 0 { 3 * p + 12 } else { 2 * p + 16 })?.0;
                if obj != 0 && !path.is_empty() {
                    if self.files.len() >= 8192 {
                        self.files.clear();
                    }
                    self.files.insert(key, path.clone());
                }
                (
                    if id == 12 { "file_open" } else { "file_create" },
                    Some(path),
                )
            }
            14 => {
                self.files.remove(&key);
                return None;
            }
            15 | 16 => {
                bytes = Some(number(b, 8 + if v == 0 { 4 * p } else { 3 * p + 4 })?);
                (
                    if id == 15 { "file_read" } else { "file_write" },
                    self.files.get(&key).cloned(),
                )
            }
            18 | 19 => (
                if id == 18 {
                    "file_delete_request"
                } else {
                    "file_rename_request"
                },
                self.files.remove(&key),
            ),
            26 | 27 => {
                self.files.remove(&key);
                (
                    if id == 26 {
                        "file_delete"
                    } else {
                        "file_rename"
                    },
                    Some(wide(b, if v == 0 { 5 * p + 4 } else { 4 * p + 8 })?.0),
                )
            }
            _ => return None,
        };
        Some((
            event,
            Data::File {
                path: path.filter(|s| !s.is_empty()),
                bytes,
            },
        ))
    }

    pub(super) fn decode(&mut self, record: &EVENT_RECORD, b: &[u8]) -> Option<TraceEvent> {
        let h = &record.EventHeader;
        let id = h.EventDescriptor.Id;
        let v = h.EventDescriptor.Version;
        let time = h.TimeStamp.checked_sub(116444736000000000)? / 10;
        if eq(&h.ProviderId, &PROCESS) {
            return self.lifecycle(id, v, b, time);
        }
        let mut transport = if eq(&h.ProviderId, &super::NETWORK) || eq(&h.ProviderId, &super::DNS)
        {
            Some(super::decode(h, b, None)?)
        } else {
            None
        };
        let pid = transport.as_ref().map_or(h.ProcessId, |e| e.pid);
        let actor = self.active.get(&pid)?;
        if self.since.get(&pid).is_some_and(|&t| time < t) {
            return None;
        }
        let key = match transport.as_ref().map(|e| &e.detail) {
            Some(Detail::Transport {
                process_start_key, ..
            }) => process_start_key.as_ref().and_then(|k| k.parse().ok()),
            _ => extended_key(record),
        };
        if let Some(key) = key
            && *self.keys.entry(pid).or_insert(key) != key
        {
            return None;
        }
        if let Some(mut event) = transport.take() {
            event.actor = Some(actor.clone());
            return Some(event);
        }
        let ptr_len = if h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER as u16 != 0 {
            4
        } else {
            8
        };
        let (event, data) = if eq(&h.ProviderId, &FILE) {
            self.file(id, v, ptr_len, pid, b)?
        } else if eq(&h.ProviderId, &REGISTRY) && v == 0 {
            self.registry(pid, id, ptr_len, b)?
        } else {
            return None;
        };
        Some(TraceEvent {
            event,
            event_unix_us: time,
            pid,
            actor: self.active.get(&pid).cloned(),
            detail: Detail::Host(data),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], at: usize, n: u32) {
        b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn add(b: &mut Vec<u8>, s: &str) {
        b.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }
    fn value(t: &mut Tracker, pid: u32) -> String {
        let mut b = vec![0; 20];
        put(&mut b, 0, 17);
        add(&mut b, "");
        add(&mut b, "test_label");
        b.extend(b"never_output_me");
        let (_, d) = t.registry(pid, 5, 8, &b).unwrap();
        assert!(
            !serde_json::to_string(&d)
                .unwrap()
                .contains("never_output_me")
        );
        let Data::Registry { key, .. } = d else {
            panic!()
        };
        key
    }
    #[test]
    fn key_scope_close_delete_and_failed_open() {
        let mut t = Tracker::default();
        let mut b = vec![0; 24];
        put(&mut b, 8, 17);
        add(&mut b, "");
        add(&mut b, "test");
        t.registry(9, 1, 8, &b).unwrap();
        assert_eq!(value(&mut t, 9), "test");
        assert_eq!(value(&mut t, 10), "");
        let mut removed = vec![0; 14];
        put(&mut removed, 0, 17);
        t.registry(9, 13, 8, &removed);
        assert_eq!(value(&mut t, 9), "");
        t.registry(9, 2, 8, &b).unwrap();
        t.registry(9, 3, 8, &removed).unwrap();
        assert_eq!(value(&mut t, 9), "");
        put(&mut b, 16, 5);
        t.registry(9, 2, 8, &b).unwrap();
        assert_eq!(value(&mut t, 9), "");
    }
    #[test]
    fn file_map_ignores_stale_or_other_process() {
        let mut t = Tracker::default();
        let mut open = vec![0; 32];
        put(&mut open, 8, 33);
        add(&mut open, "trace.txt");
        t.file(12, 1, 8, 1, &open).unwrap();
        let mut write = vec![0; 40];
        put(&mut write, 16, 33);
        put(&mut write, 36, 456);
        let lookup = |t: &mut Tracker, pid| {
            let (_, Data::File { path, bytes }) = t.file(16, 1, 8, pid, &write).unwrap() else {
                panic!()
            };
            assert_eq!(bytes, Some(456));
            path
        };
        assert_eq!(lookup(&mut t, 1).as_deref(), Some("trace.txt"));
        assert_eq!(lookup(&mut t, 2), None);
        t.file(14, 1, 8, 1, &open);
        assert_eq!(lookup(&mut t, 1), None);
    }
    #[test]
    fn lifecycle_scoped_by_parent_and_exit_identity() {
        let root = Node {
            process: Process {
                pid: 900001,
                parent_pid: 0,
                name: "parent".into(),
                birth: Some("seq:51".into()),
            },
            parent_birth: None,
            depth: 0,
        };
        let mut t = Tracker::new(false, &[root], 1);
        let mut b = vec![0; 60];
        put(&mut b, 0, 900002);
        put(&mut b, 4, 52);
        put(&mut b, 20, 900001);
        put(&mut b, 24, 50);
        b[48] = 1;
        b[49] = 1;
        add(&mut b, r"C:\dir\fixture.exe");
        assert!(t.lifecycle(1, 4, &b, 2).is_none());
        put(&mut b, 24, 51);
        let child = t.lifecycle(1, 4, &b, 3).unwrap().actor.unwrap();
        assert_eq!(child.process.name, "fixture.exe");
        assert_eq!(child.depth, 1);
        assert!(t.lifecycle(2, 2, &b, 2).is_none());
        put(&mut b, 4, 54);
        assert!(t.lifecycle(2, 2, &b, 4).is_none());
        put(&mut b, 4, 52);
        assert!(t.lifecycle(2, 2, &b, 4).is_some());
        assert!(!t.active.contains_key(&900002));
    }
    #[test]
    fn truncated_events_are_safe() {
        let mut t = Tracker::default();
        for len in 0..60 {
            let b = vec![255; len];
            for p in [4, 8] {
                for id in 1..=30 {
                    t.file(id, 1, p, 1, &b);
                    t.registry(1, id, p, &b);
                }
            }
            assert!(start(&b, 4).is_none());
        }
    }
}
