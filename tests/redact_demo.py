"""Create a public, allowlisted excerpt only from the controlled v0.4 Windows lab.
Every path, process identity, timestamp, network endpoint and key is replaced.
Do not use for arbitrary recordings.
"""
from collections import Counter
import json
from pathlib import Path
import re
import sys
import replay


def excerpt(folder):
    rows = replay.read((folder / "timeline.jsonl").read_bytes())
    records = {r["sequence"]: r for r in rows if "sequence" in r}
    alerts = replay.check_evidence(rows)
    parent = rows[0]["root_pid"]
    child = json.loads((folder / "child.json").read_text())["pid"]
    assert [(a["rule_id"], a["score"]) for a in alerts] == [
        ("ST-003", 55), ("ST-003", 80), ("ST-007", 35)]
    chosen = {seq for a in alerts for seq in a["evidence_sequences"]}
    chosen.add(alerts[0]["actor_sequence"])
    child_name = ("ST03-" + folder.name + "-child").lower()
    for seq, r in records.items():
        path = (r.get("path") or "").lower()
        if r["pid"] == parent and "\\control\\" in path and r["event"] in ("file_write", "file_rename_request"):
            chosen.add(seq)
        if r["pid"] != child:
            continue
        if r["event"] == "process_exit":
            chosen.add(seq)
        if child_name in r.get("key", "").lower() and r.get("status") == 0 and r["event"] != "registry_open":
            chosen.add(seq)
        if child_name in path and (
                r["event"] in ("file_create", "file_rename_request", "file_rename", "file_delete")
                or r["event"] == "file_write" and r["bytes"] == 33
                or r["event"] == "file_read" and r["bytes"] == 64):
            chosen.add(seq)
    assert Counter(records[s]["pid"] for s in chosen) == {parent: 48, child: 16}
    base = 1_798_509_600_000_000
    actors = {
        parent: dict(name="python.exe", pid=1000, birth="seq:101", parent_pid=0, parent_birth=None, depth=0),
        child: dict(name="python.exe", pid=1001, birth="seq:102", parent_pid=1000, parent_birth="seq:101", depth=1)
    }
    result = [dict(event="timeline_start", root_pid=1000, event_unix_us=base,
                   scope="subtree", sample="redacted-excerpt")]
    for seq in sorted(chosen):
        src = records[seq]
        who = actors[src["pid"]]
        event = src["event"]
        assert not src["late"] and re.fullmatch("[a-z_]+", event)
        row = dict(sequence=len(result), category=src["category"], event=event, actor=who, pid=who["pid"],
                   event_unix_us=base+src["event_unix_us"]-rows[0]["event_unix_us"], late=False)
        if row["category"] == "file":
            path = src["path"].lower()
            pair = re.search(r"\\(batch|control)\\example-([0-9]{2})\.txt$", path)
            if pair:
                path = f"{pair[1]}\\example-{pair[2]}.txt"
            elif path.endswith("\\handoff.py"):
                path = "handoff.py"
            elif child_name in path:
                path = "child.txt" if path.endswith(".txt") else "child.renamed"
            else:
                raise ValueError("not a fixture file")
            row.update(path="C:\\Lab\\" + path, bytes=src["bytes"])
            assert row["bytes"] is None or isinstance(row["bytes"], int)
        elif row["category"] == "registry":
            assert src["key_source"] in ("key_object", "base_object", "event", "relative")
            assert src["value_name"] in ("TestLabel", None)
            row.update(key=r"HKCU\Software\SentinelTraceLab", key_source=src["key_source"],
                       status=0, value_name=src["value_name"])
        elif row["category"] == "dns":
            assert src["query"].lower() == "localhost" and src["qtype"] in (1, 28)
            row.update(query="localhost", qtype=src["qtype"], status=None)
        elif row["category"] == "network":
            assert event == "etw_tcp_connect" and src["remote"].startswith("127.0.0.1:")
            row.update(local="127.0.0.1:51001", remote="127.0.0.1:51002", status=0, bytes=None, process_start_key=None)
        else:
            assert row["category"] == "process"
            row.update(exit_code=0 if event == "process_exit" else None)
        result.append(row)
    result.append(dict(event="timeline_stats", events=len(chosen), late=0,
                       events_lost=0, buffers_lost=0, queue_dropped=0))
    return result


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    folder = Path(sys.argv[1]).resolve()
    assert folder.parent == Path("target").resolve() and re.fullmatch(r"v04-[0-9a-f]{32}", folder.name)
    result = replay.lines(excerpt(folder))
    assert folder.name not in result and "Users" not in result and "ST03" not in result
    with Path(sys.argv[2]).open("x", encoding="utf-8", newline="\n") as out:
        out.write(result)
