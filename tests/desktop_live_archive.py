"""Read back one local v1.0 GUI acceptance archive after the collector has
exited. No capturing, elevation, previews, or exports outside that test folder."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import tempfile

from desktop_driver import desktop
from desktop_history import open_library, select, export, wait
from desktop_ui import ready
from history import call

def check_packet(con,root,cli,items):
    port=int((root/"port.txt").read_text())
    decoded=[json.loads(x) for x in subprocess.check_output([cli,"--read",root/"packets.pcapng","--dns-port",str(port),"--json"]).splitlines()][:-1]
    restored=call(cli,root/"lab.sqlite3","export","1","--out",root/"replayed.pcapng") if not (root/"replayed.pcapng").exists() else None
    assert restored is None or restored=={"exported":1}
    assert (root/"replayed.pcapng").read_bytes()==(root/"packets.pcapng").read_bytes()
    assert len(decoded)==len(items)
    observations=[json.loads(r[0]) for r in con.execute("SELECT body FROM records WHERE sid=2 ORDER BY pos")]
    hdr,actor,stats=observations[0],observations[1]["actor"],observations[-1]
    assert actor["birth"]==hdr["birth"] and actor["pid"]==hdr["pid"]
    assert actor["name"].lower()=="python.exe" and not stats["target_exited"]
    assert not any(stats["network_etw"][k] for k in ("events_lost","buffers_lost","queue_dropped"))
    rows=list(con.execute("SELECT p.state,p.delta_us,p.peer_sid,p.peer_pos,e.evidence,e.image,e.pid,e.birth FROM pairings p LEFT JOIN events e ON e.sid=p.peer_sid AND e.pos=p.peer_pos WHERE p.sid=1 ORDER BY p.pos"))
    assert len(rows)==len(items) and len(rows)>0
    for pkt,orig,link in zip(items,decoded,rows,strict=True):
        state,delta,sid,pos,method,image,pid,birth=link
        assert state=="matched" and sid==2 and method=="bracketed_etw"
        assert (pid,birth,image)==(actor["pid"],actor["birth"],actor["name"])
        assert orig["decoded"]==pkt["decoded"]
        etw=observations[pos]
        assert etw["sequence"]==pos and etw["pid"]==pid and not etw.get("actor")
        assert etw["event_unix_us"]-pkt["event_unix_us"]==delta
        assert hdr["event_unix_us"]<=pkt["event_unix_us"]<=stats["verified_until_us"]
        d=pkt["decoded"]
        assert {d["source"],d["destination"]}=={etw["local"],etw["remote"]}
        assert all(a.startswith("127.0.0.1:") for a in [etw["local"],etw["remote"]])
        assert any(a.endswith(":"+str(port)) for a in [etw["local"],etw["remote"]])
        if d["protocol"]=="UDP":
            assert abs(delta)<=250000
            assert (etw["event"]=="etw_udp_send" and d["source"]==etw["local"]) or (
                etw["event"]=="etw_udp_receive" and d["destination"]==etw["local"])
        else:
            assert abs(delta)<=2000000 and etw["event"] in ("etw_tcp_connect","etw_tcp_accept") and etw["status"]==0
    assert all(r["event"].startswith(("etw_tcp_","etw_udp_")) and r["pid"]==actor["pid"] for r in observations[2:-1])
    # The observer must survive ordinary JSONL export without granting
    # process matches to unknown hosts. Use a new, disposable case here.
    with tempfile.TemporaryDirectory(prefix="samehost-",dir=root) as temporary:
        work=Path(temporary)
        export=work/"observation.jsonl"
        call(cli,root/"lab.sqlite3","export","2","--out",export)
        assert list(map(json.loads,export.read_bytes().splitlines()))==observations
        db=work/"reopen.sqlite3"
        run=lambda *args:call(cli,db,*args)
        run("import",root/"packets.pcapng","--dns-port",str(port))
        run("import",export,"--host","exported-lab")
        assert run("search","--pairing","unmatched")["total"]==len(rows)
        run("import",root/"packets.pcapng","--dns-port",str(port),"--host","exported-lab")
        result=run("search","--pairing","matched","--limit","200")
        assert result["total"]==len(rows) and len(result["items"])==len(rows)
        assert all(r["peer_pid"]==actor["pid"] and r["peer_birth"]==actor["birth"] and r["peer_sid"]==2 for r in result["items"])
        assert run("verify")["sessions_verified"]==3
        print("PASS new case, unknown host stays unresolved, same-host observer export restores identical PID and birth",flush=True)
    print("PASS independent SQLite-to-PCAPNG protocol, endpoints, host PID/birth and time check",
          len(rows),"frames",len(observations)-2,"companion events",max(abs(row[1]) for row in rows),"max abs delta us",flush=True)

def verify(exe,root):
    db=root/"lab.sqlite3"
    cli=exe.with_name("sentineltrace.exe")
    assert root.parent==Path("target").resolve() and re.fullmatch(r"v09-[0-9a-f]{32}",root.name)
    assert not db.is_symlink() and db.is_file()
    before=hashlib.sha256(db.read_bytes()).digest()
    sessions=call(cli,db,"sessions")
    assert all(s["origin"]=="live" for s in sessions["items"])
    by_id={s["id"]:s for s in sessions["items"]}
    kind=by_id[1]["kind"]
    ids=[1,2] if kind=="packet" else [1]
    assert sorted(by_id)==ids
    assert call(cli,db,"verify")["sessions_verified"]==len(ids)
    with closing(sqlite3.connect(db)) as con:
        con.execute("pragma query_only=ON")
        assert con.execute("pragma integrity_check").fetchone()==("ok",)
        assert not con.execute("pragma foreign_key_check").fetchall()
        for sid in ids:
            h=hashlib.sha256()
            for body,frame in con.execute("SELECT body,frame FROM records WHERE sid=? ORDER BY pos",(sid,)):
                b=body.encode()
                h.update(struct.pack("<Q",len(b))+b)
                h.update(struct.pack("<Q",len(frame))+frame if frame is not None else b"\xff"*8)
            assert h.hexdigest()==by_id[sid]["digest"]
        items=[json.loads(row[0]) for row in con.execute("SELECT body FROM records WHERE sid=1 ORDER BY pos")]
        if kind=="packet":
            check_packet(con,root,cli,items)
        else:
            assert kind=="timeline" and items==[json.loads(line) for line in (root/"timeline.jsonl").read_bytes().splitlines()]
            assert by_id[1]["alerts"]==by_id[1]["active"]==3
            found=call(cli,db,"search","--rule","ST-007")
            assert found["total"]==1 and found["items"][0]["score"]==35
            assert call(cli,db,"search","--category","registry","--q","TestLabel")["total"]>=2
    with desktop(exe,"--db",db) as (p,proc):
        ready(p,"timeline")
        open_library(p,len(ids))
        select(p,*ids)
        for ext in ["json","html"]:
            dest=root/("investigation."+ext)
            if not dest.exists():export(p,proc,dest,"本機驗收","指定本機測試範圍")
        j=json.loads((root/"investigation.json").read_bytes())
        assert j["events"]==sessions["totals"]["events"]
        html=(root/"investigation.html").read_text("utf8")
        assert "本機驗收" in html and "<script" not in html
        for text in (html,(root/"investigation.json").read_text("utf8")):
            assert not any(marker in text for marker in (
                "ST03_PRIVATE_TEST_VALUE","ST03_FILE_PAYLOAD_MUST_NOT_APPEAR",
                "ST04_TEST_DATA_ONLY_NEVER_EXECUTED","SentinelTrace temporary test document",
                '"payload":','"decoded":','"frame":','"body":'))
        assert all(s["digest"] in html for s in by_id.values())
        p.click('tr[data-sid="1"] .hRestore')
        p.wait_for_function("()=>session.meta.archive_id===1 && finished() && !hist.pending",timeout=18000)
        assert p.evaluate("session.meta.state==='done'")
        assert p.evaluate("session.rows.map(r=>r.raw)")==[x for x in items if "sequence" in x]
        if kind=="packet":
            p.wait_for_function("()=>session.hasLinks")
            assert p.evaluate("session.matched===session.rows.length")
            assert len(j["pairings"])==len(items)
            assert all(x["peer_sid"]==2 and x["peer_pid"] for x in j["pairings"])
            assert "bracketed_etw" in json.dumps(j,ensure_ascii=False)
        else:
            assert j["alerts"]==3 and "ST-007" in html
            assert len(j["profiles"])==1 and j["profiles"][0]==call(cli,db,"profile","1")
            assert j["profiles"][0]["assessment"]["sha256"] in html
            assert p.evaluate("session.meta.inspected && !!session.meta.profile")
            assert p.evaluate("session.alerts.length===3")
            assert p.evaluate("session.detect")==items[-2]
            assert p.evaluate("session.stats")==items[-1]
            assert bool(j["sessions"][0]["limited"])==items[-2]["coverage_limited"]
            assert any(r.get("unresolved_skipped")==items[-2]["unresolved_skipped"] for r in j["sessions"][0]["health"])
            refs={(v["sid"],v["seq"]) for v in j["evidence"]}
            assert all((a["sid"],seq) in refs for a in j["findings"] for seq in a["evidence_sequences"]+[a["actor_sequence"]])
            assert sorted(a["score"] for a in j["findings"])==[35,55,80]
    assert before==hashlib.sha256(db.read_bytes()).digest()
    print("PASS independent database digests, native cold replay, exact rows, HTML/JSON evidence, read-only database",kind,j["events"],"events",len(j["evidence"]),"evidence records",flush=True)

if __name__=="__main__":
    assert __debug__
    args=argparse.ArgumentParser()
    args.add_argument("exe",type=Path)
    args.add_argument("root",type=Path)
    a=args.parse_args()
    verify(a.exe.resolve(),a.root.resolve())
