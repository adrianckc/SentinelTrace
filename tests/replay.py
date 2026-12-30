"""End-to-end CLI verification with synthetic records only. No event is executed."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

EPOCH = 1_750_000_000_000_000


def sample():
    rows = [dict(event="timeline_start", scope="all", root_pid=None, event_unix_us=EPOCH)]
    actors = {}

    def emit(pid, event, **fields):
        cat = "dns" if event.startswith("etw_dns") else "network" if event.startswith("etw_") else event.split("_")[0]
        rows.append(dict(sequence=len(rows), event=event, actor=actors[pid], category=cat,
                         pid=pid, event_unix_us=EPOCH + 10000 * len(rows), late=False, **fields))

    def register(pid, image, parent=0):
        actors[pid] = dict(pid=pid, parent_pid=parent, birth=f"seq:{pid}", name=image,
                           parent_birth=actors[parent]["birth"] if parent else None,
                           depth=int(bool(parent)))
        emit(pid, "process_start" if parent else "process_present")

    def connect(pid, addr="192.0.2.45:443"):
        emit(pid, "etw_tcp_connect", remote=addr, status=0)

    register(100, "EXCEL.EXE")
    register(110, "convert.exe")
    register(120, "agent.exe")
    register(130, "lab.exe")
    register(200, "pwsh.exe", 100)
    emit(200, "etw_dns_query", query="demo.example", qtype=1)
    connect(200)
    emit(200, "file_write", path=r"C:\Lab\Downloads\example.exe", bytes=1)
    key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    emit(200, "registry_open", key=key, status=0)
    emit(200, "registry_set_value", key=key, value_name="SyntheticRecord", status=0)
    for i in range(16):
        name = f"C:\\Lab\\Demo\\{i}.txt"
        emit(110, "file_write", path=name, bytes=1)
        emit(110, "file_rename_request", path=name)
    for i in range(6):
        emit(110, "file_read", path=f"C:\\Lab\\Samples\\{i}.csv", bytes=24)
    emit(110, "file_write", path=r"C:\Lab\Batch.zip", bytes=32)
    connect(110)
    for i in range(10):
        emit(120, "etw_dns_query", query=f"abcdef0123456789abcdef0123456{i:03}.unit.example", qtype=16)
    emit(130, "file_write", path=r"C:\Lab\marker.py", bytes=10)
    register(210, "python.exe", 130)
    emit(210, "file_read", path=r"C:\Lab\marker.py", bytes=10)
    emit(210, "registry_set_value", key=r"Software\Lab", value_name="Sample", status=0)
    emit(210, "etw_dns_query", query="localhost", qtype=1)
    connect(210, "127.0.0.1:60000")
    rows.append(dict(event="timeline_stats", events=len(rows)-1, late=0,
                     events_lost=0, buffers_lost=0, queue_dropped=0))
    return rows


def lines(rows):
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def read(data):
    return [json.loads(row) for row in data.splitlines()]


def check_evidence(rows):
    events = {r["sequence"]: r for r in rows if "sequence" in r}
    assert list(events) == list(range(1, rows[-1]["events"] + 1))
    alerts = [r for r in rows if r["event"] == "alert"]
    assert len(set(a["alert_id"] for a in alerts)) == len(alerts)
    for a in alerts:
        last = events[a["trigger_sequence"]]
        actor = events[a["actor_sequence"]]
        assert actor["event"] in ("process_present", "process_start")
        assert last["actor"] == a["actor"] == actor["actor"]
        assert last["event_unix_us"] == a["event_unix_us"]
        assert a["evidence_sequences"] == sorted({n for f in a["factors"] for n in f["sequences"]})
        assert a["score"] == min(100, sum(x["points"] for x in a["factors"]))
        assert a["evidence_sequences"][-1] == last["sequence"]
        for n in a["evidence_sequences"]:
            assert n in events and not events[n]["late"]
            assert events[n]["event_unix_us"] <= last["event_unix_us"]
    stats = rows[-2]
    assert stats["event"] == "detection_stats"
    assert len(alerts) == stats["alerts"] == stats["active"] + stats["suppressed"]
    assert stats["max_active_score"] == max((a["score"] for a in alerts if a["disposition"] == "active"), default=0)
    return alerts


def run(exe, *args, expected=0):
    result = subprocess.run([exe, *args], capture_output=True, timeout=15)
    assert result.returncode == expected, (result.returncode, result.stderr.decode("utf-8", "replace")[:300])
    return result.stdout


def verify(exe, folder):
    src, dest, policy = [folder / name for name in ("來源.jsonl", "new report.jsonl", "review.json")]
    records = sample()
    src.write_text(lines(records), encoding="utf-8-sig")
    data = src.read_bytes()
    run(exe, "--analyze", src, "--out", dest)
    enriched = read(dest.read_bytes())
    assert enriched == read(run(exe, "--analyze", src, "--json"))
    assert enriched == read(run(exe, "--analyze", dest, "--json"))
    assert [r for r in enriched if r["event"] not in ("alert", "detection_stats")] == records
    alerts = check_evidence(enriched)
    assert [(a["rule_id"], a["score"]) for a in alerts] == [
        ("ST-001", 80), ("ST-006", 65), ("ST-002", 90), ("ST-003", 55),
        ("ST-003", 80), ("ST-004", 65), ("ST-005", 60), ("ST-007", 35)]
    assert enriched[-2]["duplicates"] == 7 and not enriched[-2]["coverage_limited"]
    assert b"ST-007" in run(exe, "--analyze", src)
    run(exe, "--analyze", src, "--out", src, expected=1)
    run(exe, "--analyze", src, "--out", dest, expected=1)
    assert data == src.read_bytes() and read(dest.read_bytes()) == enriched
    forged = deepcopy(enriched)
    forged[-2]["active"] = 0
    next(r for r in forged if r["event"] == "alert")["score"] = 0
    src.write_text(lines(forged), encoding="utf-8")
    assert read(run(exe, "--analyze", src, "--json")) == enriched

    entry = dict(id="demo-1", image="convert.exe", rule_id="ST-003", max_score=55,
                 target=r"C:\Lab\Demo", reason="approved fixture", expires_unix_s=4_102_444_800)
    policy.write_text(json.dumps(dict(version=1, entries=[entry])), encoding="utf-8-sig")
    result = read(run(exe, "--analyze", src, "--exceptions", policy, "--json"))
    alerts = check_evidence(result)
    assert result[-2]["suppressed"] == 1 and result[-2]["active"] == 7
    assert alerts[3]["exception"] == entry and alerts[4]["disposition"] == "active"
    policy.write_text('{"version":1,"entries":[],"unknown":1}', encoding="utf-8")
    invalid = folder / "invalid.jsonl"
    run(exe, "--analyze", src, "--out", invalid, "--exceptions", policy, expected=1)
    assert not invalid.exists()
    policy.write_text(" " * 1048577, encoding="utf-8")
    run(exe, "--analyze", src, "--exceptions", policy, expected=1)

    for key in ("events_lost", "buffers_lost", "queue_dropped"):
        damaged = deepcopy(records)
        damaged[-1][key] = 1
        src.write_text(lines(damaged), encoding="utf-8")
        result = read(run(exe, "--analyze", src, "--json", expected=1))
        assert result[-2]["source_loss"] and result[-2]["coverage_limited"]
    delayed = deepcopy(records)
    delayed[-2].update(late=True, event_unix_us=EPOCH)
    delayed[-1]["late"] = 1
    src.write_text(lines(delayed), encoding="utf-8")
    result = read(run(exe, "--analyze", src, "--json"))
    assert result[-2]["late_skipped"] == 1 and result[-2]["coverage_limited"]
    assert all(a["rule_id"] != "ST-007" for a in check_evidence(result))

    bad = [lines(r) for r in [records[1:], records[:-1], records * 2, records[:1] + records,
                              records[:4] + records[5:], records + [dict(event="alert")]]]
    bad.extend(["{", "x" * 1048577, "", "[]"])
    for pos, changes in [
        (0, dict(scope="invalid")), (0, dict(scope="subtree", root_pid=1)),
        (1, dict(event="anything")), (1, dict(late=True)), (2, dict(pid=1)),
        (2, dict(sequence=1)), (4, dict(actor=None)), (6, dict(qtype=None)),
        (7, dict(remote=None)), (8, dict(bytes=None)), (9, dict(status=None)),
        (10, dict(category="file")), (-1, dict(events=0)), (-1, dict(late=1)),
        (-1, dict(queue_dropped=-1))]:
        damaged = deepcopy(records)
        damaged[pos].update(changes)
        bad.append(lines(damaged))
    for body in bad:
        src.write_text(body, encoding="utf-8")
        out = read(run(exe, "--analyze", src, "--json", expected=1))
        assert not any(r["event"] == "detection_stats" for r in out)
    print("PASS synthetic replay,", len(records)-2, "events, 7 rules, 8 alerts, 7 repeats,",
          len(bad), "malformed recordings, loss, late events, exceptions, recompute and create-only output")


def verify_limits(exe, folder):
    """Exercise both state limits, then confirm new events are still analyzed."""
    path = folder / "limits.ndjson"
    with path.open("x", encoding="utf-8") as dest:
        dest.write(lines([dict(event="timeline_start", scope="all", root_pid=None, event_unix_us=EPOCH)]))
        total = 0

        def emit(pid, category, name, **fields):
            nonlocal total
            total += 1
            actor = dict(pid=pid, name="job.exe", parent_pid=0, birth=f"seq:{pid}", depth=0, parent_birth=None)
            row = dict(event=name, sequence=total, category=category, late=False, actor=actor,
                       pid=pid, event_unix_us=EPOCH+total, **fields)
            dest.write(json.dumps(row) + "\n")

        for pid in range(1, 8194):
            emit(pid, "process", "process_present")
        for pid in range(1, 129):
            for i in range(512):
                emit(pid, "file", "file_read", path=f"C:\\Lab\\{i}.txt", bytes=2)
        emit(8193, "file", "file_read", path="C:\\Lab\\ignored.txt", bytes=2)
        for i in range(8):
            name = f"C:\\Lab\\{i}.csv"
            emit(129, "file", "file_write", path=name, bytes=1)
            emit(129, "file", "file_rename_request", path=name)
        dest.write(lines([dict(event="timeline_stats", events=total, late=0, events_lost=0,
                               buffers_lost=0, queue_dropped=0)]))
    start = time.perf_counter()
    output = run(exe, "--analyze", path).splitlines()
    elapsed = time.perf_counter() - start
    stats = json.loads(output[-1])
    assert len(output) == 2 and b"ST-003" in output[0]
    assert stats["active"] == 1 and stats["max_active_score"] == 55
    assert stats["coverage_limited"] and stats["evictions"] == 32769 and stats["identity_skipped"] == 1
    print("PASS synthetic capacity test,", total, "events, 8193 actors, 65536 facts,",
          "eviction reporting and subsequent detection, replay seconds", round(elapsed, 3))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with TemporaryDirectory(dir="target") as directory:
        verify(sys.argv[1], Path(directory))
        if sys.argv[2:] == ["--limits"]:
            verify_limits(sys.argv[1], Path(directory))
