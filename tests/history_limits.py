"""Bounded offline stress, failure recovery and database lock contention.
Use only synthetic, temporary data. Does not create any network traffic."""
from pathlib import Path
from contextlib import closing
import argparse
import hashlib
import json
import sqlite3
import struct
import tempfile
import time

from history import call, EPOCH, example, encode

def bulk_pairing(exe,root):
    # Repeat fixed, synthetic EPBs in time windows that cannot overlap.
    # This also exercises chronological joins when the same tuple reappears.
    db=root/"pairs.sqlite3"
    cli=lambda *args:call(exe,db,*args)
    data=Path("Example.pcapng").read_bytes()
    frames=[]
    k=0
    while k<len(data):
        block,n=struct.unpack_from("<II",data,k)
        assert 12<=n<=len(data)-k
        if block==6:
            if not frames:
                header=data[:k]
            high,low=struct.unpack_from("<II",data,k+12)
            frames.append((bytearray(data[k:k+n]),(high<<32)+low))
        k+=n
    assert len(frames)==39
    epochs=1282
    count=epochs*len(frames)
    assert count==49998
    packet=root/"bulk.pcapng"
    timeline=root/"bulk.ndjson"
    rows=example()
    net=rows[3:-1]
    assert len(net)==9
    out=rows[:3]
    with packet.open("xb") as f:
        f.write(header)
        for i in range(epochs):
            delta=5_000_000*i
            for block,t in frames:
                ts=t+delta
                struct.pack_into("<II",block,12,ts>>32,ts&0xffffffff)
                f.write(block)
            for event in net:
                out.append(dict(event,event_unix_us=event["event_unix_us"]+delta,sequence=len(out)))
    out.append(dict(rows[-1],events=len(out)-1))
    timeline.write_bytes(encode(out))
    cli("import",packet,"--host","shared")
    assert cli("search","--pairing","unmatched")["total"]==count
    t=time.monotonic()
    cli("import",timeline,"--host","shared")
    duration=round(time.monotonic()-t,3)
    assert cli("sessions")["totals"]["matched"]==count
    with closing(sqlite3.connect(db)) as con:
        # For every packet the selected event belongs to the same exchange.
        for pos,seq,pid in con.execute("SELECT p.pos,e.seq,e.pid FROM pairings p JOIN events e ON p.peer_sid=e.sid AND p.peer_pos=e.pos ORDER BY p.pos"):
            frame=pos%13
            assert pid==3200 and seq==3+3*(pos//13)+min(2,frame)
    assert cli("search","--pid","3200","--category","packet","--offset",str(count-1))["items"][0]["seq"]==1
    dest=root/"summary.json"
    cli("report","--sessions","1,2","--out",dest)
    report=json.loads(dest.read_bytes())
    assert report["packets"]==count and len(report["pairings"])==250
    assert cli("verify")["sessions_verified"]==2
    print("PASS",count,"packet links, 1282 separated windows, packet report limit 250, late network import seconds",duration,flush=True)
    return db

def run(exe,root):
    db=root/"history.sqlite3"
    cli=lambda *args,**kwargs:call(exe,db,*args,**kwargs)
    def create(sid,count):
        path=root/f"events-{sid}.jsonl"
        start=EPOCH+sid*100_000_000
        with path.open("x",encoding="utf8") as f:
            print(json.dumps(dict(event="basic_start",network_etw=True,pid=55,event_unix_us=start)),file=f)
            for i in range(1,count+1):
                domain="shared.test" if i%500==0 else f"host-{sid}-{i}.test"
                print(json.dumps(dict(event="etw_dns_query",category="dns",sequence=i,event_unix_us=start+i*100,
                    pid=55,query=domain,qtype=1,status=None),separators=(",",":")),file=f)
            print(json.dumps(dict(event="basic_stats",events=count,samples=2,network_etw=dict(
                queue_dropped=0,buffers_lost=0,events_lost=0))),file=f)
        return path
    timers=[]
    for i in range(1,4):
        path=create(i,49998)
        t=time.monotonic()
        assert cli("import",path)["saved"][0]=={"id":i,"created":True}
        timers.append(round(time.monotonic()-t,3))
    assert cli("sessions")["totals"]["events"]==149994
    t=time.monotonic()
    events=cli("search","--q","shared.TEST","--limit","200")
    search=round(time.monotonic()-t,3)
    assert events["total"]==297 and len(events["items"])==200
    assert cli("search","--offset","149993")["items"][0]["seq"]==1
    assert cli("search","--session","2","--seq","49998")["total"]==1
    hits=cli("related")
    assert hits["total"]==1 and hits["items"][0]["hits"]==297 and hits["items"][0]["sources"]==3
    # Exercise the full 1,000 IOC, 32 rule and 512 comparison value budget.
    pack=root/"limits.json"
    doc=dict(schema="sentineltrace.intel.v1",indicators=[],rules=[])
    for i in range(1000):
        doc["indicators"].append(dict(id=f"domain-{i}",kind="domain",source="Local",
            level="low",confidence=55,value=f"d{i}.test" if i else "shared.test"))
    for i in range(32):
        names=[f"absent-{i}-{j}.test" for j in range(15)]+["shared.test"]
        doc["rules"].append(dict(yaml=f"""title: Rule {i}
logsource: {{category: dns_query}}
detection:
  a:
    QueryName: {json.dumps(names)}
  condition: a
"""))
    pack.write_text(json.dumps(doc),encoding="utf8")
    t=time.monotonic()
    intel=cli("hunt","--sessions","1,2,3","--intel",pack)
    assert intel["total"]==297*33 and intel["stats"]["events"]==149994
    assert intel["group_count"]==33 and len(intel["rule_coverage"])==32
    for entry,row in zip(doc["rules"],intel["rule_coverage"],strict=True):
        sha=hashlib.sha256(entry["yaml"].encode()).hexdigest()
        assert row==dict(id="sigma-"+sha[:16],category="dns_query",rule_sha256=sha,
                         enabled=True,eligible=149994,hits=297,unknown=0)
    assert all(g["sessions"]=={"1":99,"2":99,"3":99} and len(g["samples"])==6 for g in intel["groups"])
    print("PASS 1000 IOC + 32 Sigma, 149994 events, 9801 matches, seconds",round(time.monotonic()-t,3),flush=True)
    # Reject an extra comparison even when each individual field is within bounds.
    first=doc["rules"][0]["yaml"]
    doc["rules"][0]["yaml"]=first.replace("QueryName: [",'QueryName: ["extra.test", ')
    pack.write_text(json.dumps(doc),encoding="utf8")
    cli("hunt","--sessions","1","--intel",pack,fail=True)
    doc["rules"][0]["yaml"]=first
    doc["indicators"].append(dict(doc["indicators"][0],id="one-over",value="over.test"))
    pack.write_text(json.dumps(doc),encoding="utf8")
    cli("hunt","--sessions","1","--intel",pack,fail=True)
    dest=root/"large.json"
    cli("report","--sessions","1,2,3","--out",dest)
    report=json.loads(dest.read_bytes())
    assert report["events"]==149994 and len(report["timeline"])==150
    related=report["related"]["items"][0]
    assert [r["seq"] for r in related["evidence"]]==[500,500,500]
    assert related["locations"]=="S1 #500, S2 #500, S3 #500"
    print("PASS",report["events"],"rows across 3 sessions, archive seconds",timers,"literal query seconds",search,"DB bytes",db.stat().st_size,flush=True)
    cli("import",create(4,49999),fail=True)
    small=create(5,1)
    with closing(sqlite3.connect(db)) as con:
        con.execute("begin immediate")
        cli("import",small,fail=True)
        assert cli("sessions")["total"]==3
        con.rollback()
    assert cli("import",small)["saved"][0]=={"id":4,"created":True}
    assert cli("verify")["sessions_verified"]==4
    print("PASS 50,001-line overflow and lock contention leave no half session, retry verified")

if __name__=="__main__":
    assert __debug__
    parser=argparse.ArgumentParser()
    parser.add_argument("cli",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hist06-",dir="target") as folder:
        run(args.cli.resolve(),Path(folder))
        bulk_pairing(args.cli.resolve(),Path(folder))
