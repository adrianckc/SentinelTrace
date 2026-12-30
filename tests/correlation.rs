use sentineltrace::{
    engine::{Event, changes},
    model::*,
};

fn sample(id: &str, state: &str) -> Snapshot {
    let mut s = Snapshot::default();
    let birth = Some(id.to_string());
    s.processes.insert(
        42,
        Process {
            pid: 42,
            parent_pid: 7,
            name: "demo.exe".into(),
            birth: birth.clone(),
        },
    );
    s.sockets.insert(
        Endpoint {
            pid: 42,
            local: "127.0.0.1:49152".parse().unwrap(),
            remote: Some("127.0.0.1:443".parse().unwrap()),
            protocol: Protocol::Tcp,
            owner_birth: birth,
        },
        SocketInfo {
            state: state.into(),
            count: 1,
        },
    );
    s
}

#[test]
fn baseline_is_not_a_start_event() {
    let s = sample("a", "ESTABLISHED");
    assert!(matches!(
        changes(None, &s, false).as_slice(),
        [
            Event::Baseline {
                processes: 1,
                endpoints: 1,
                unresolved: 0
            },
            Event::ProcessPresent { .. },
            Event::SocketPresent { .. }
        ]
    ));
    assert_eq!(changes(None, &s, true).len(), 1);
    assert!(changes(Some(&s), &s, false).is_empty());
}

#[test]
fn pid_reuse_same_binary_same_tuple_splits_ownership() {
    let a = sample("first", "ESTABLISHED");
    let b = sample("second", "ESTABLISHED");
    let diff = changes(Some(&a), &b, false);
    let [
        Event::SocketGone { socket: old },
        Event::ProcessGone { .. },
        Event::ProcessSeen { .. },
        Event::SocketSeen { socket: new },
    ] = diff.as_slice()
    else {
        panic!("{diff:?}")
    };
    assert_eq!(old.owner.unwrap().birth.as_deref(), Some("first"));
    assert_eq!(new.owner.unwrap().birth.as_deref(), Some("second"));
}

#[test]
fn state_changes_without_reopening() {
    let a = sample("same", "SYN_SENT");
    let b = sample("same", "ESTABLISHED");
    let diff = changes(Some(&a), &b, true);
    let [Event::SocketChanged { previous, socket }] = diff.as_slice() else {
        panic!("{diff:?}")
    };
    assert_eq!(previous.state, "SYN_SENT");
    assert_eq!(socket.info.state, "ESTABLISHED");
}

#[test]
fn missing_birth_never_matches_by_pid() {
    let mut a = sample("a", "ESTABLISHED");
    a.processes.get_mut(&42).unwrap().birth = None;
    assert!(a.owner(a.sockets.keys().next().unwrap()).is_none());
    a.filter(Some(42), None);
    assert_eq!(a.sockets.len(), 1);
    a.filter(None, Some("DEMO.EXE"));
    assert_eq!(a.processes.len(), 1);
    assert!(a.sockets.is_empty());
}

#[test]
fn mismatched_birth_is_unresolved() {
    let mut a = sample("a", "ESTABLISHED");
    a.processes.get_mut(&42).unwrap().birth = Some("new".into());
    assert!(matches!(
        changes(None, &a, true)[0],
        Event::Baseline { unresolved: 1, .. }
    ));
}

#[test]
fn name_and_pid_filters_intersect() {
    let mut a = sample("a", "ESTABLISHED");
    a.filter(Some(42), Some("DEMO.EXE"));
    assert_eq!(a.sockets.len(), 1);
    a.filter(Some(43), Some("demo.exe"));
    assert!(a.processes.is_empty() && a.sockets.is_empty());
}

#[test]
fn repeated_socket_count_changes() {
    let a = sample("a", "ESTABLISHED");
    let mut b = sample("a", "ESTABLISHED");
    b.sockets.values_mut().next().unwrap().count = 2;
    assert!(matches!(
        changes(Some(&a), &b, false).as_slice(),
        [Event::SocketChanged { .. }]
    ));
}
