"""Benign Windows ETW lab. Only the separately launched observer is elevated."""
from collections import Counter
import ctypes
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import time

import replay
import timeline_windows as timeline

MARKER = b"# ST04_TEST_DATA_ONLY_NEVER_EXECUTED\n"
DOCUMENT = b"SentinelTrace temporary test document\n"


def burst(folder, count):
    folder.mkdir()
    for i in range(count):
        source = folder / f"example-{i:02}.txt"
        dest = source.with_suffix(".done")
        with source.open("xb", buffering=0) as f:
            f.write(DOCUMENT)
        try:
            source.rename(dest)
            assert dest.read_bytes() == DOCUMENT
        finally:
            source.unlink(missing_ok=True)
            dest.unlink(missing_ok=True)
    folder.rmdir()


def root(folder):
    timeline.wait(folder / "start", 220 if folder.name.startswith(("v06-", "v07-", "v08-", "v09-")) else 110)
    if (folder / "finish").exists():
        return
    timeline.exercise(folder, "root")
    burst(folder / "control", 7)
    burst(folder / "batch", 16)
    marker = folder / "handoff.py"
    with marker.open("xb", buffering=0) as f:
        f.write(MARKER)
        os.fsync(f.fileno())
    try:
        # Start this fixed test file. The marker is never loaded as code.
        subprocess.run([sys.executable, "-B", "-S", __file__, "child", str(folder)],
                       check=True, timeout=15)
    finally:
        marker.unlink()


def child(folder):
    with (folder / "handoff.py").open("rb", buffering=0) as marker:
        assert marker.read(128) == MARKER
    timeline.exercise(folder, "child")
    timeline.wait(folder / "finish", 10)


def batch_target(folder):
    # ETW reports the Volume device path, not the drive letter.
    device = ctypes.create_unicode_buffer(32768)
    lookup = ctypes.WinDLL("kernel32", use_last_error=True).QueryDosDeviceW
    lookup.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong)
    lookup.restype = ctypes.c_ulong
    if not lookup(folder.drive, device, len(device)):
        raise ctypes.WinError(ctypes.get_last_error())
    return device.value + str(folder / "batch")[len(folder.drive):]


def make_policy(folder):
    entry = dict(id="live-control-04", image=Path(sys.executable).name, rule_id="ST-003",
                 target=batch_target(folder), max_score=55, expires_unix_s=int(time.time()) + 900,
                 reason="Temporary lab conversion in one new folder")
    with (folder / "live-policy.json").open("x", encoding="utf-8") as out:
        json.dump(dict(version=1, entries=[entry]), out)


def verify(folder):
    timeline.verify(folder, detected=True)
    path = folder / "timeline.jsonl"
    data = path.read_bytes()
    assert MARKER.strip() not in data and DOCUMENT.strip() not in data
    assert all(not (folder / name).exists() for name in ["batch", "control", "handoff.py"])
    captured = replay.read(data)
    exe = Path("target/release/sentineltrace.exe").resolve()
    rows = replay.read(replay.run(exe, "--analyze", path, "--json"))
    live_policy = folder / "live-policy.json"
    if live_policy.exists():
        original = replay.check_evidence(captured)
        print("live policy", captured[-2], flush=True)
        assert captured == replay.read(replay.run(exe, "--analyze", path, "--exceptions", live_policy, "--json"))
        assert captured[-2]["active"] == 2 and captured[-2]["suppressed"] == 1
        assert captured[-2]["exceptions_loaded"] == 1
        entry = json.loads(live_policy.read_bytes())["entries"][0]
        for live, raw in zip(original, replay.check_evidence(rows), strict=True):
            expected = dict(raw, disposition="suppressed", exception=entry) if raw["score"] == 55 else raw
            assert live == expected
        assert [r for r in captured if "sequence" in r] == [r for r in rows if "sequence" in r]
    else:
        assert captured == rows
    stats = rows[-2]
    print("without exceptions", stats, flush=True)
    assert rows[0]["scope"] == "subtree" and rows[-1]["late"] == 0
    assert sum(r["event"] == "detection_stats" for r in rows) == 1
    assert stats["ruleset"] == "1.1.2"
    alerts = replay.check_evidence(rows)
    events = {r["sequence"]: r for r in rows if "sequence" in r}
    print("categories", dict(Counter(r["category"] for r in events.values())), flush=True)
    print("decisions", [(a["rule_id"], a["score"], a["trigger_sequence"],
                         len(a["evidence_sequences"])) for a in alerts], flush=True)
    root_pid = rows[0]["root_pid"]
    child_info = json.loads((folder / "child.json").read_text())
    for subdir, n in [("control", 7), ("batch", 16)]:
        selected = [r for r in events.values() if r["pid"] == root_pid and
                    f"\\{subdir}\\" in (r.get("path") or "").lower()]
        for name in ("file_write", "file_rename_request", "file_rename", "file_delete"):
            assert len({r["path"] for r in selected if r["event"] == name}) == n, (subdir, name)
    assert sorted((a["rule_id"], a["score"]) for a in alerts) == [
        ("ST-003", 55), ("ST-003", 80), ("ST-007", 35)]
    assert stats["active"] == 3 and stats["duplicates"] == 7 and stats["suppressed"] == 0
    assert all(stats[k] == 0 for k in ["identity_skipped", "evictions", "oversized_skipped",
                                        "late_skipped", "source_loss"])
    assert stats["coverage_limited"] == (stats["unresolved_skipped"] > 0)
    for a in alerts:
        evidence = [events[n] for n in a["evidence_sequences"]]
        assert a["disposition"] == "active" and a["exception"] is None
        if a["rule_id"] == "ST-003":
            assert a["target"].endswith("\\batch") and a["actor"]["pid"] == root_pid
            count = 8 if a["score"] == 55 else 16
            writes = {r["path"]: r["sequence"] for r in evidence if r["event"] == "file_write"}
            moves = {r["path"]: r["sequence"] for r in evidence if r["event"] == "file_rename_request"}
            assert len(writes) == len(moves) == count and writes.keys() == moves.keys()
            assert all(writes[p] < moves[p] and "\\batch\\" in p.lower() for p in writes)
        else:
            assert a["actor"]["pid"] == child_info["pid"]
            assert [r["event"] for r in evidence] == ["file_write", "process_start", "file_read",
                            "registry_set_value", "etw_dns_query", "etw_tcp_connect"]
            write, start, read, reg, dns, tcp = evidence
            assert write["pid"] == root_pid and start["actor"]["parent_birth"] == write["actor"]["birth"]
            assert all(r["pid"] == child_info["pid"] for r in evidence[1:])
            assert write["path"].lower() == read["path"].lower() and read["path"].endswith("handoff.py")
            assert reg["status"] == 0 and reg["value_name"] == "TestLabel"
            assert child_info["name"].lower() in reg["key"].lower()
            assert dns["query"].lower() == "localhost"
            assert tcp["remote"] == f"127.0.0.1:{child_info['tcp']}" and tcp["status"] == 0

    policy = folder / "review.json"
    batch = next(a for a in alerts if a["score"] == 55)
    entry = dict(id="test-04", image=batch["actor"]["name"], rule_id="ST-003",
                 target=batch["target"], max_score=55, expires_unix_s=int(time.time()) + 3600,
                 reason="Verified temporary plain text conversion")
    policy.write_text(json.dumps(dict(version=1, entries=[entry])), encoding="utf-8")
    report = replay.read(replay.run(exe, "--analyze", path, "--exceptions", policy, "--json"))
    decisions = replay.check_evidence(report)
    assert report[-2]["active"] == 2 and report[-2]["suppressed"] == 1
    for initial, reviewed in zip(alerts, decisions, strict=True):
        if initial["score"] == 55:
            assert reviewed == dict(initial, disposition="suppressed", exception=entry)
        else:
            assert reviewed == initial
    assert path.read_bytes() == data
    print("PASS threshold control, score increase, five-category evidence, tested script was data only, "
          "exact replay, scoped exception and escalation, privacy and fixture cleanup")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    mode, path = sys.argv[1:]
    folder = Path(path).resolve()
    assert folder.parent == Path("target").resolve() and re.fullmatch(r"v0[45678]-[0-9a-f]{32}", folder.name)
    {"root": root, "child": child, "verify": verify, "policy": make_policy}[mode](folder)
