use crate::model::*;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event<'a> {
    Baseline {
        processes: usize,
        endpoints: usize,
        unresolved: usize,
    },
    ProcessPresent {
        process: &'a Process,
    },
    ProcessSeen {
        process: &'a Process,
    },
    ProcessGone {
        process: &'a Process,
    },
    SocketPresent {
        #[serde(flatten)]
        socket: Socket<'a>,
    },
    SocketSeen {
        #[serde(flatten)]
        socket: Socket<'a>,
    },
    SocketChanged {
        #[serde(flatten)]
        socket: Socket<'a>,
        previous: &'a SocketInfo,
    },
    SocketGone {
        #[serde(flatten)]
        socket: Socket<'a>,
    },
}

#[derive(Debug, Serialize)]
pub struct Socket<'a> {
    #[serde(flatten)]
    pub endpoint: &'a Endpoint,
    #[serde(flatten)]
    pub info: &'a SocketInfo,
    pub owner: Option<&'a Process>,
    pub owner_status: &'static str,
}

fn socket<'a>(s: &'a Snapshot, ep: &'a Endpoint, info: &'a SocketInfo) -> Socket<'a> {
    let owner = s.owner(ep);
    let owner_status = if owner.is_some() {
        "matched"
    } else if matches!(info.state.as_str(), "TIME_WAIT" | "CLOSED") {
        "inactive"
    } else if ep.pid == 0 {
        "no_pid"
    } else {
        match s.processes.get(&ep.pid) {
            None => "process_missing",
            Some(p) if p.birth.is_none() => "birth_unknown",
            Some(_) => "identity_unconfirmed",
        }
    };
    Socket {
        endpoint: ep,
        info,
        owner,
        owner_status,
    }
}

/// Times are observation times. New and missing rows are not OS notifications.
pub fn changes<'a>(
    prev: Option<&'a Snapshot>,
    now: &'a Snapshot,
    changes_only: bool,
) -> Vec<Event<'a>> {
    use Event::*;
    let mut events = Vec::new();
    let Some(old) = prev else {
        events.push(Baseline {
            processes: now.processes.len(),
            endpoints: now.sockets.len(),
            unresolved: now
                .sockets
                .keys()
                .filter(|ep| now.owner(ep).is_none())
                .count(),
        });
        if !changes_only {
            events.extend(
                now.processes
                    .values()
                    .map(|process| ProcessPresent { process }),
            );
            events.extend(now.sockets.iter().map(|(ep, info)| SocketPresent {
                socket: socket(now, ep, info),
            }));
        }
        return events;
    };

    // Retain the original owner on disappearance, even if Windows reused a PID.
    for (ep, info) in &old.sockets {
        if !now.sockets.contains_key(ep) {
            events.push(SocketGone {
                socket: socket(old, ep, info),
            });
        }
    }
    for (pid, process) in &old.processes {
        if now.processes.get(pid) != Some(process) {
            events.push(ProcessGone { process });
        }
    }
    for (pid, process) in &now.processes {
        if old.processes.get(pid) != Some(process) {
            events.push(ProcessSeen { process });
        }
    }
    for (ep, info) in &now.sockets {
        let socket = socket(now, ep, info);
        match old.sockets.get(ep) {
            None => events.push(SocketSeen { socket }),
            Some(previous) if info != previous => events.push(SocketChanged { socket, previous }),
            _ => {}
        }
    }
    events
}
