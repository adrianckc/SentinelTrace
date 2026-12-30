use serde::Serialize;
use std::{collections::BTreeMap, io, net::SocketAddr};

/// Each successful sample must contain all supported tables. Never substitute an
/// empty table on a read error: it would manufacture a burst of close events.
pub trait Collector {
    fn sample(&mut self) -> io::Result<Snapshot>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct Process {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// Opaque per-boot birth identifier. None when access is restricted.
    pub birth: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Endpoint {
    pub pid: u32,
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    /// Set only when the collector checked process identity across the read.
    pub owner_birth: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SocketInfo {
    pub state: String,
    pub count: usize,
}

#[derive(Default)]
pub struct Snapshot {
    pub processes: BTreeMap<u32, Process>,
    pub sockets: BTreeMap<Endpoint, SocketInfo>,
}

impl Snapshot {
    pub fn owner(&self, ep: &Endpoint) -> Option<&Process> {
        let p = self.processes.get(&ep.pid)?;
        (ep.pid != 0 && ep.owner_birth.as_ref()? == p.birth.as_ref()?).then_some(p)
    }

    pub fn filter(&mut self, pid: Option<u32>, name: Option<&str>) {
        self.processes.retain(|id, p| {
            pid.is_none_or(|v| *id == v) && name.is_none_or(|n| p.name.eq_ignore_ascii_case(n))
        });
        if name.is_some() {
            // A name filter must never match an unresolved owner by PID alone.
            self.sockets = std::mem::take(&mut self.sockets)
                .into_iter()
                .filter(|(ep, _)| self.owner(ep).is_some())
                .collect();
        } else if let Some(id) = pid {
            self.sockets.retain(|ep, _| ep.pid == id);
        }
    }
}
