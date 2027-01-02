"""Read-only local verification of desktop lab artifacts. No screenshots, file
dialogs, captures, exports, or writes to release directories. Print counts only.
"""
from pathlib import Path
import json
import hashlib
import sys

from desktop_driver import desktop
from desktop_ui import ready,query,choose
import replay


def verify(exe, timeline, packets):
    cli=exe.with_name("sentineltrace.exe")
    path=timeline/"timeline.jsonl"
    trace=packets/"packets.pcapng"
    port=int((packets/"port.txt").read_text())
    baseline=[hashlib.sha256(f.read_bytes()).digest() for f in (path,trace)]
    raw=replay.read(path.read_bytes())
    # A v0.5 archive uses the original ruleset version. Re-analysis must
    # preserve every other field and agree with the current CLI in full.
    analyzed=replay.read(replay.run(cli,"--analyze",path,"--json"))
    assert raw[-2]["event"]=="detection_stats"
    assert raw[-2]["ruleset"] in ("0.5.0","0.6.0","0.7.0","0.8.0","0.9.0","1.0.0","1.1.0","1.1.1","1.1.2") and analyzed[-2]["ruleset"]=="1.1.2"
    assert raw[:-2]+[dict(raw[-2],ruleset="1.1.2"),raw[-1]]==analyzed
    proof=json.loads((timeline/"evidence.json").read_bytes())
    events=[r for r in raw if r.get("sequence")]
    assert len(events)==raw[-1]["events"]
    with desktop(exe,"--open",path) as (p,proc):
        ready(p,"timeline")
        assert not p.evaluate("isDemo()")
        assert p.evaluate("session.rows.map(r=>r.raw)")==events
        assert p.evaluate("session.stats")==raw[-1]
        assert p.evaluate("session.detect")==analyzed[-2]
        assert p.evaluate("session.detect.coverage_limited") == bool(raw[-2]["unresolved_skipped"])
        assert p.evaluate("session.alerts.map(({idx,...alert})=>alert)")==replay.check_evidence(raw)
        choose(p,"alerts")
        p.click("#queue [data-rule=ST-007]")
        p.click("#allEvidence")
        assert p.evaluate("shown.map(r=>r.raw)")==proof["records"]
        assert len(proof["records"])==6
        print("PASS local desktop timeline readback, full event equality",len(events),"events, 3 alerts, 6 linked records")
    source=replay.read(replay.run(cli,"--json","--read",trace,"--dns-port",str(port)))[:-1]
    with desktop(exe,"--open", trace, "--dns-port",port) as (p,proc):
        ready(p,"packet")
        assert p.evaluate("session.rows.map(r=>r.raw.decoded)")==[r["decoded"] for r in source]
        assert p.evaluate("session.rows.map(r=>r.time)")==[r["unix_us"] for r in source]
        assert p.evaluate("session.rows.every(r=>r.src.ip==='127.0.0.1' && r.dst.ip==='127.0.0.1')")
        query(p,"udp && dns",6)
        query(p,"tcp && dns",6)
        query(p,"dns && dns.type == A",12)
        query(p,"ip.addr == 127.0.0.1",len(source))
        p.locator(".gridRow").first.click()
        p.wait_for_selector(".hexRow")
        assert p.evaluate("showFrame.message.length")==source[0]["captured"]
        print("PASS local desktop frame readback, all timestamps and decoding equal to CLI",len(source),"frames, 12 DNS")
    assert baseline==[hashlib.sha256(f.read_bytes()).digest() for f in (path,trace)]
    print("PASS files unchanged")


if __name__=="__main__":
    verify(*[Path(f).resolve() for f in sys.argv[1:]])
