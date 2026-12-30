"""No-network CLI acceptance, SQLite independent inspection, and deterministic
packet/ETW teaching pair using RFC 5737 addresses. No machine data."""
from pathlib import Path
import argparse
from contextlib import closing
import copy
import hashlib
import json
import sqlite3
import struct
import subprocess
import tempfile
import time

EPOCH=1_798_509_600_000_000

def example():
    actor=dict(name="sample-client.exe",pid=3200,parent_pid=0,birth="seq:6101",parent_birth=None,depth=0)
    items=[dict(event="timeline_start",root_pid=3200,event_unix_us=EPOCH,scope="subtree",sample="synthetic")]
    def add(event,cat,t,**fields):
        items.append(dict(event=event,category=cat,actor=actor,pid=3200,sequence=len(items),
                          event_unix_us=EPOCH+t,late=False,**fields))
    add("process_present","process",0,exit_code=None)
    add("etw_dns_query","dns",5500,query="SENTINEL.test.",qtype=1,status=None)
    for i in range(3):
        base=i*(13*7500+100_000)
        def net(op,t,port,status=None):
            add("etw_"+op,"network",base+t,local="192.0.2.10:"+str(port),
                remote="198.51.100.53:53",status=status,bytes=None,process_start_key=None)
        net("udp_send",7100,52010+i)
        net("udp_receive",15300,52010+i)
        net("tcp_connect",26000,51010+i,0)
    items.append(dict(event="timeline_stats",events=len(items)-1,late=0,events_lost=0,buffers_lost=0,queue_dropped=0))
    return items


def encode(items):
    return b"".join(json.dumps(item,ensure_ascii=False,separators=(",",":")).encode()+b"\n" for item in items)

def fixture():
    dest=Path("Example.network.ndjson")
    b=encode(example())
    if not dest.exists():
        with dest.open("xb") as f:
            f.write(b)
    assert dest.read_bytes()==b
    return dest

def call(exe,db,*args,fail=False):
    p=subprocess.run([exe,"--db",db,*args],capture_output=True,timeout=40)
    if fail:
        assert p.returncode and not p.stdout,(p.returncode,p.stdout[:200])
        return
    assert not p.returncode,(args,p.stderr.decode(errors="replace"))
    return json.loads(p.stdout)

def policy_history(exe,root):
    db=root/"policy.sqlite3"
    run=lambda *a,**kw:call(exe,db,*a,**kw)
    timeline=Path("Example.ndjson")
    baseline=list(map(json.loads,subprocess.check_output([exe,"--analyze",timeline,"--json"]).splitlines()))
    a,=[e for e in baseline if e.get("score")==55 and e["event"]=="alert"]
    entry=dict(id="scoped-test",rule_id=a["rule_id"],image=a["actor"]["name"],target=a["target"],
               max_score=55,expires_unix_s=int(time.time())+600,reason="Local lab policy")
    policy=root/"policy.json"
    policy.write_text(json.dumps(dict(version=1,entries=[entry])),encoding="utf-8")
    assert run("import",timeline,"--exceptions",policy)["saved"]==[dict(id=1,created=True)]
    assert run("sessions")["totals"]["active"]==2
    # Neither a rename nor a different policy replaces historical decisions.
    renamed=root/"renamed.ndjson"
    renamed.write_bytes(timeline.read_bytes())
    assert run("import",renamed)["saved"]==[dict(id=1,created=False)]
    suppressed=run("search","--disposition","suppressed")
    assert suppressed["total"]==1 and suppressed["items"][0]["score"]==55
    reanalyzed=root/"reanalyzed.jsonl"
    run("export","1","--out",reanalyzed)
    assert list(map(json.loads,reanalyzed.read_bytes().splitlines()))==baseline
    assert run("search","--disposition","suppressed")==suppressed
    dest=root/"audit.json"
    run("report","--sessions","1","--out",dest)
    data=json.loads(dest.read_bytes())
    assert [(a["score"],a["disposition"]) for a in data["findings"]]==[(80,"active"),(35,"active"),(55,"suppressed")]
    assert data["sessions"][0]["active"]==2 and data["alerts"]==3
    assert run("verify")["sessions_verified"]==1
    print("PASS archived suppression retained after policy-free replay and duplicate import, report decisions unchanged")

def check(exe,root):
    db=root/"events.sqlite3"
    run=lambda *a,**kw:call(exe,db,*a,**kw)
    pc=Path("Example.pcapng")
    timeline=fixture()
    run("sessions",fail=True)
    assert not db.exists()
    invalid=root/"invalid.jsonl"
    invalid.write_bytes(encode(example()[:-1]))
    run("import",invalid,fail=True)
    assert not db.exists()
    assert run("import",pc,"--host","lab")["saved"]==[dict(id=1,created=True)]
    assert run("search","--pairing","unmatched")["total"]==39
    assert run("import",timeline,"--host","other")["saved"][0]["id"]==2
    assert run("search","--pairing","matched")["total"]==0
    assert run("import",timeline,"--host","lab")["refreshed"]==[1]
    assert run("import",timeline,"--host","lab")["saved"]==[dict(id=3,created=False)]
    assert run("verify")["sessions_verified"]==3
    assert run("search","--pairing","matched","--pid","3200")["total"]==39
    assert run("search","--pairing","matched","--port","53","--protocol","UDP")["total"]==6
    assert run("search","--session","1","--q","sample-client")["total"]==39
    links=run("search","--session","1")["items"]
    assert {x["peer_sid"] for x in links}=={3} and {x["peer_pid"] for x in links}=={3200}
    assert all(x["method"]=="timeline_etw" and x["delta_us"] is not None for x in links)
    assert {x["peer_event"] for x in links}=={"etw_udp_receive","etw_udp_send","etw_tcp_connect"}
    assert run("related","--sessions","2,3")["total"]==0
    domain=run("related","--sessions","1,3","--kind","dns")
    assert domain["total"]==1 and domain["items"][0]["value"]=="sentinel.test" and domain["items"][0]["hits"]==13
    assert run("search","--kind","dns","--value","sentinel.test")["total"]==14
    assert run("search","--from-us",str(EPOCH+7500),"--to-us",str(EPOCH+7500))["total"]==1
    assert run("search","--q","%_' OR 1=1 --")["total"]==0
    run("search","--limit","0",fail=True)
    run("search","--limit","201",fail=True)
    run("search","--from-us","3","--to-us","2",fail=True)
    run("search","--category","invalid",fail=True)
    run("search","--pid","321","--pid","321",fail=True)
    assert run("search","--category","packet","--seq","1")["items"][0]["peer_seq"]==3
    assert run("import","--demo")["saved"][0]["id"]==4
    assert run("search","--category","alert","--min-score","70","--disposition","active")["total"]==1
    assert run("search","--rule","ST-003")["total"]==2
    assert run("search","--q","testlabel")["total"]==3
    pages=[run("search","--limit","10","--offset",str(off)) for off in range(0,130,10)]
    keys=[(e["ts"],e["sid"],e["pos"]) for page in pages for e in page["items"]]
    assert len(keys)==pages[0]["total"]==len(set(keys)) and sorted(keys,reverse=True)==keys
    raw=root/"restored.pcapng"
    run("export","1","--out",raw)
    assert raw.read_bytes()==pc.read_bytes()
    run("export","1","--out",raw,fail=True)
    assert raw.read_bytes()==pc.read_bytes()
    dest=root/"replay.jsonl"
    run("export","4","--out",dest)
    assert len(dest.read_bytes().splitlines())==70
    safe=root/"scope.json"
    run("report","--sessions","1","--out",safe)
    assert b"sample-client.exe" not in safe.read_bytes()
    assert all(x["peer_pid"] is None and x["peer_sid"] is None for x in json.loads(safe.read_bytes())["pairings"])
    dest=root/"case.json"
    out=run("report","--sessions","1,3,4","--out",dest,"--title","測試 & Report","--notes","a\nb")
    data=json.loads(dest.read_bytes())
    assert out["sha256"]==hashlib.sha256(dest.read_bytes()).hexdigest()
    assert data["events"]==114 and len(data["pairings"])==39 and data["alerts"]==3
    assert [a["score"] for a in data["findings"]]==[80,55,35]
    refs={(e["sid"],e["seq"]) for e in data["evidence"]}
    assert all((a["sid"],n) in refs for a in data["findings"] for n in a["evidence_sequences"]+[a["actor_sequence"]])
    assert not any(k in dest.read_bytes() for k in (b'"frame":',b'"body":',b'"payload":',b'"decoded":'))
    run("report","--sessions","1,3,4","--out",dest,fail=True)
    assert out["sha256"]==hashlib.sha256(dest.read_bytes()).hexdigest()
    run("report","--sessions","3,3","--out",root/"bad.json",fail=True)
    run("report","--sessions","1,9","--out",root/"bad.json",fail=True)
    assert not (root/"bad.json").exists()
    html=root/"case.html"
    run("report","--sessions","1,3,4","--out",html,"--title","<script>alert(1)</script>","--notes","<img src=bad> & '\"")
    b=html.read_text("utf8")
    assert "Content-Security-Policy" in b and "<script" not in b and "<img" not in b and "&lt;img" in b
    assert "ST-007" in b and "sample-client.exe" in b and "sentinel.test" in b
    print("PASS independent CLI imports, reopen, order, dedup, host isolation, 39 links, 13 DNS pivots, search, replay, HTML/JSON")
    # A colliding PID but a different birth makes every pair ambiguous.
    conflict=copy.deepcopy(example())
    conflict[1]["actor"]["birth"]="seq:9999"
    path=root/"different.jsonl"
    path.write_bytes(encode(conflict))
    run("import",path,"--host","lab")
    assert run("search","--pairing","matched")["total"]==0
    assert run("search","--pairing","ambiguous")["total"]==39
    assert all(x["peer_pid"] is None and x["peer_sid"] is None for x in run("search","--pairing","ambiguous")["items"])
    assert run("verify")["sessions_verified"]==5
    old=run("sessions")
    run("import",invalid,fail=True)
    assert run("sessions")==old
    with closing(sqlite3.connect(db)) as dbx, dbx:
        assert dbx.execute("pragma integrity_check").fetchone()==("ok",)
        assert not dbx.execute("pragma foreign_key_check").fetchall()
        for sid,digest in dbx.execute("select id,digest from sessions"):
            h=hashlib.sha256()
            for body,frame in dbx.execute("select body,frame from records where sid=? order by pos",(sid,)):
                j=body.encode()
                h.update(struct.pack("<Q",len(j))+j)
                h.update(struct.pack("<Q",len(frame))+frame if frame is not None else b"\xff"*8)
            assert h.hexdigest()==digest
        dbx.execute("update records set body=body||' ' where sid=4 and pos=1")
    run("verify",fail=True)
    run("export","4","--out",root/"corrupt.jsonl",fail=True)
    run("report","--sessions","4","--out",root/"corrupt.json",fail=True)
    assert not list(root.glob("corrupt.*"))
    other=root/"foreign.db"
    with closing(sqlite3.connect(other)) as c, c:
        c.execute("create table something(value text)")
    before=other.read_bytes()
    call(exe,other,"import",pc,fail=True)
    assert other.read_bytes()==before
    print("PASS PID reuse invalidates stale links, recovery boundaries, independent row digests, corruption refusal, foreign SQLite preservation")

if __name__=="__main__":
    assert __debug__
    parser=argparse.ArgumentParser()
    parser.add_argument("cli",type=Path)
    a=parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path("target"),prefix="hist06-") as temp:
        check(a.cli.resolve(),Path(temp))
        policy_history(a.cli.resolve(),Path(temp))
