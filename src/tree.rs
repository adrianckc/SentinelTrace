//! Construct a forest without connecting children to a reused parent PID.
use crate::model::Process;
use serde::Serialize;
use std::{collections::BTreeMap, io};

#[derive(Clone, Debug, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Node {
    #[serde(flatten)]
    pub process: Process,
    pub parent_birth: Option<String>,
    pub depth: usize,
}

fn identity(p: &Process) -> Option<(bool, u64)> {
    let s = p.birth.as_deref()?;
    Some((
        s.starts_with("seq:"),
        s.strip_prefix("seq:").unwrap_or(s).parse().ok()?,
    ))
}

pub fn older(parent: &Process, child: &Process) -> bool {
    match (identity(parent), identity(child)) {
        (Some((a, x)), Some((b, y))) => {
            parent.pid != 0 && parent.pid == child.parent_pid && a == b && x < y
        }
        _ => false,
    }
}

pub fn build(processes: &BTreeMap<u32, Process>, root: Option<u32>) -> io::Result<Vec<Node>> {
    let mut children = BTreeMap::<u32, Vec<u32>>::new();
    let mut roots = Vec::new();
    for p in processes.values() {
        if processes
            .get(&p.parent_pid)
            .is_some_and(|parent| older(parent, p))
        {
            children.entry(p.parent_pid).or_default().push(p.pid);
        } else {
            roots.push(p.pid);
        }
    }
    if let Some(pid) = root {
        if !processes.contains_key(&pid) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("PID {pid} not present"),
            ));
        }
        roots = vec![pid];
    }
    let mut stack: Vec<_> = roots.into_iter().rev().map(|pid| (pid, 0usize)).collect();
    let mut result = Vec::new();
    // Strict birth ordering makes cycles impossible, even for malformed parent links.
    while let Some((pid, depth)) = stack.pop() {
        let p = &processes[&pid];
        let parent_birth = processes
            .get(&p.parent_pid)
            .filter(|parent| older(parent, p))
            .and_then(|parent| parent.birth.clone());
        result.push(Node {
            process: p.clone(),
            depth,
            parent_birth,
        });
        if let Some(list) = children.get(&pid) {
            stack.extend(list.iter().rev().map(|&child| (child, depth + 1)));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forest_rejects_reuse_unknowns_and_cycles() {
        let mut ps = BTreeMap::new();
        for (pid, parent, id) in [
            (7, 8, "seq:4"),
            (8, 7, "seq:12"),
            (9, 8, "seq:13"),
            (10, 7, "123"),
            (11, 7, ""),
        ] {
            ps.insert(
                pid,
                Process {
                    pid,
                    parent_pid: parent,
                    name: "test".into(),
                    birth: (!id.is_empty()).then(|| id.into()),
                },
            );
        }
        let v = build(&ps, None).unwrap();
        assert_eq!(
            v.iter().map(|n| n.depth).collect::<Vec<_>>(),
            [0, 1, 2, 0, 0]
        );
        assert_eq!(v[0].parent_birth, None);
        assert_eq!(v[2].parent_birth.as_deref(), Some("seq:12"));
        let branch = build(&ps, Some(8)).unwrap();
        assert_eq!(branch.len(), 2);
        assert_eq!(branch[0].depth, 0);
        assert!(build(&ps, Some(404)).is_err());
    }
}
