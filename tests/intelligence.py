"""Local v1.0 integration. No external intelligence queries, no elevated capture."""
import argparse
from contextlib import closing
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

from history import call
from reputation_windows import actor, check

PACK = Path("Example-intel.json")
RULE = Path("Example-sigma.yml")


def groups(h):
    assert h["schema"] == "sentineltrace.hunt.v1"
    assert h["stats"]["ioc_hits"] + h["stats"]["sigma_hits"] == h["total"]
    assert h["group_count"] == len(h["groups"]) and h["total"] == sum(s["count"] for s in h["groups"])
    return {g["id"]: g for g in h["groups"]}


def demo(exe, root):
    audit = check(exe, "--intel", PACK)
    assert (audit["active_iocs"], audit["active_rules"]) == (4, 3)
    assert "document" not in audit
    h = check(exe, "--intel", PACK, "--scan", "Example.ndjson")
    assert h["pack_sha256"] == audit["pack_sha256"]
    by_id = groups(h)
    assert h["stats"]["events"] == 64 and h["total"] == 5 and len(by_id) == 4
    assert [x["seq"] for x in by_id["LAB-FILE"]["samples"]] == [2, 3]
    assert [x["seq"] for x in by_id["LAB-DNS"]["samples"]] == [62]
    assert {x["samples"][0]["seq"] for x in h["groups"] if x["kind"] == "sigma"} == {58, 62}
    bulk = check(exe,"--intel","Example-ioc.csv","--scan","Example.pcapng")
    assert groups(bulk)["CSV-DNS"]["count"] == 12 and groups(bulk)["CSV-CLIENT"]["count"] == 39
    key_hits = check(exe,"--intel","Example-ioc.csv","--scan","Example.ndjson")
    original = [json.loads(line) for line in Path("Example.ndjson").read_bytes().splitlines()]
    actual = [row["sequence"] for row in original if row.get("key")==r"HKCU\Software\SentinelTraceLab"]
    assert [h["seq"] for h in groups(key_hits)["CSV-KEY"]["samples"]] == actual == [57,58,59,60,61]
    assert key_hits["total"] == len(actual)
    assert check(exe,"--intel","Example-ioc.csv","--scan","Example.network.ndjson")["total"]==21
    single = check(exe, "--intel", RULE, "--scan", "Example.ndjson")
    assert single["total"] == 1 and single["groups"][0]["samples"][0]["seq"] == 62
    out = root / "教學證據.json"
    pcap = check(exe, "--intel", PACK, "--scan", "Example.pcapng", "--out", out)
    assert json.loads(out.read_bytes()) == pcap
    check(exe, "--intel", PACK, "--scan", "Example.ndjson", "--out", out, fail=True)
    assert json.loads(out.read_bytes()) == pcap
    packets = [json.loads(line)["decoded"] for line in subprocess.check_output(
        [exe, "--read", "Example.pcapng", "--json"]).splitlines()[:-1]]
    net = ipaddress.ip_network("198.51.100.0/24")
    in_net = [i for i,d in enumerate(packets,1) if any(ipaddress.ip_address(d[k].split(":")[0]) in net
              for k in ["source","destination"])]
    reqs = [i for i,d in enumerate(packets,1) if d["dns"] and d["dns"]["name"].endswith(".test")
            and not d["dns"]["response"] and d["destination"].endswith(":53")]
    assert pcap["total"] == len(in_net) + len(reqs) == 45
    assert [v["seq"] for v in groups(pcap)["LAB-NET"]["samples"]] == in_net[:6]
    rule = next(g for g in pcap["groups"] if g["kind"] == "sigma")
    assert [v["seq"] for v in rule["samples"]] == reqs
    marker = check(exe, "--inspect", "Example-marker.txt", "--intel", PACK, "--yara", "Example.yar")
    digest = hashlib.sha256(Path("Example-marker.txt").read_bytes()).hexdigest()
    assert marker["sha256"] == digest == groups(marker["intelligence"])["LAB-HASH"]["title"]
    assert len(marker["yara"]["matches"]) == 2
    assert not check(exe, "--inspect", RULE, "--intel", PACK)["intelligence"]["total"]
    print("PASS offline 64 events/5 hits, 39 packets/45 hits, YAML, SHA-256 + YARA, no overwrite")


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.anchors = []

    def handle_starttag(self,tag,attrs):
        assert tag not in ("img","script","iframe","link","object","embed","base")
        assert not any(k.startswith("on") or k in ("src","srcdoc") for k, _ in attrs)
        if tag == "a":
            self.anchors.append(attrs)
        else:
            assert not any(k == "href" for k, _ in attrs)


def store(exe, root, previous=None):
    db = root / "investigation.sqlite3"
    for f in ["Example.ndjson", "Example.pcapng", "Example.network.ndjson"]:
        result = call(previous or exe, db, "import", f, "--host", "demo")
        assert result["saved"][0]["created"]
    old = hashlib.sha256(db.read_bytes()).hexdigest()
    def run(*args, **kw):
        return call(exe, db, *args, **kw)
    data = run("hunt", "--sessions", "1,2", "--intel", PACK)
    assert data["total"] == 50 and data["stats"]["events"] == 103
    assert [s["sid"] for s in data["sessions"]] == [1,2]
    assert groups(data)["LAB-NET"]["sessions"] == {"2":39}
    combined = run("hunt","--sessions","3,2","--intel",PACK)
    assert groups(combined)["LAB-NET"]["sessions"] == {"2":39,"3":9}
    assert combined["total"] == 54
    for ids in ["1,1","","-1","0","4",",".join(map(str,range(1,22)))]:
        run("hunt", "--sessions",ids,"--intel",PACK,fail=True)
    bad = root / "lab.json"
    pack = json.loads(PACK.read_bytes())
    pack["indicators"][0]["source"] = "<img src=x>"
    pack["indicators"][0]["note"] = "EXCLUDED-NOTE"
    pack["rules"][0]["yaml"] = pack["rules"][0]["yaml"].replace("本機測試程序查詢 localhost","'<script>demo</script>'")
    bad.write_text(json.dumps(pack,ensure_ascii=False),encoding="utf8")
    for ext in ["json","html"]:
        out = root / ("report."+ext)
        r = run("report", "--sessions", "1,2", "--intel",bad,"--out",out)
        body = out.read_text("utf8")
        assert hashlib.sha256(out.read_bytes()).hexdigest() == r["sha256"]
        assert "EXCLUDED-NOTE" not in body and "SENTINELTRACE-V07" not in body
        if ext=="json":
            doc = json.loads(body)
            hunt = doc["intelligence"]
            assert hunt["total"] == 50 and doc["alerts"] == 3
            evidence = {(e["sid"], e["seq"]) for e in doc["evidence"]}
            for g in hunt["groups"]:
                assert all((v["sid"],v["seq"]) in evidence for v in g["samples"])
        else:
            # Only the fixed contents navigation is allowed, with no extra attributes.
            tags = Tags()
            tags.feed(body)
            tags.close()
            sections = "sources intel groups alerts evidence related pairs timeline".split()
            expected = [[("href", "#" + name)] for name in sections]
            expected += [[("class", "back"), ("href", "#contents")]] * len(sections)
            assert tags.anchors == expected
            assert "&lt;script&gt;" in body and "&lt;img src=x&gt;" in body and "S1 #62" in body
    plain = root / "old.json"
    run("report", "--sessions","1","--out",plain)
    assert "intelligence" not in json.loads(plain.read_bytes())
    assert hashlib.sha256(db.read_bytes()).hexdigest() == old
    assert call(previous or exe,db,"verify")["sessions_verified"] == 3
    with closing(sqlite3.connect(db)) as c:
        c.execute("update records set body=body||' ' where sid=2 and pos=1")
        c.commit()
    run("hunt", "--sessions","1,2","--intel",PACK,fail=True)
    broken = root / "broken-report.json"
    run("report","--sessions","1,2","--intel",PACK,"--out",broken,fail=True)
    assert not broken.exists() and run("hunt","--sessions","1","--intel",PACK)["total"] == 5
    print("PASS scoped SQL hunts, reports, evidence, HTML escaping, immutable DB, tamper rejection",
          "with prior-version DB" if previous else "")


def invalid(exe, root):
    for args in [[],["--scan"],["--out",root/"bad.html"],["--scan","Example.ndjson","--scan","Example.pcapng"],
                 ["--dns-port","0"],["--scan","Example.pcapng","--dns-port","0"]]:
        check(exe,"--intel",*([PACK] if args else []),*args,fail=True)
    yml=root/"bad.yaml"
    for raw in [b"X"*16385,b"\xff",b"\x00",b"title: x\n",b"["*10000,("a:\n"+"  - &a [1,2]\n"+"  - *a\n"*60).encode(),
                RULE.read_bytes().replace(b"QueryName",b"CommandLine"),RULE.read_bytes()+b"\n---\n"+RULE.read_bytes()]:
        yml.write_bytes(raw)
        check(exe,"--intel",yml,fail=True)
    modified=root/"test.json"
    for raw in ['{}','null','{"schema":"sentineltrace.intel.v1","schema":"sentineltrace.intel.v1"}',
        '{"schema":"sentineltrace.intel.v1","unexpected":[]}',"a"*393217]:
        modified.write_text(raw,encoding="utf8")
        check(exe,"--intel",modified,fail=True)
    pack=json.loads(PACK.read_bytes())
    pack["indicators"][0]["enabled"]=False
    pack["indicators"][1]["expires_unix_s"]=1
    pack["rules"][0]["enabled"]=False
    modified.write_text(json.dumps(pack),encoding="utf8")
    result=check(exe,"--intel",modified,"--scan","Example.ndjson")
    assert result["expired"]==1 and result["disabled"]==2 and result["total"]==1
    disabled,active,unavailable=result["rule_coverage"]
    assert not disabled["enabled"] and disabled["eligible"]==disabled["hits"]==0
    assert active["enabled"] and active["hits"]==1
    assert unavailable["enabled"] and unavailable["eligible"]==0
    assert all(r["rule_sha256"]==hashlib.sha256(entry["yaml"].encode()).hexdigest()
               for r,entry in zip(result["rule_coverage"],pack["rules"],strict=True))
    assert "yaml" not in json.dumps(result["rule_coverage"])
    print("PASS negative cases, disabled, expired and per-rule evidence")


def live_pack(root):
    digest=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    doc=json.loads(PACK.read_bytes())
    doc["indicators"] += [
        dict(id="OWN-HASH",kind="sha256",value=digest,source="Lab",confidence=100,level="informational"),
        dict(id="LOCAL-UDP",kind="ip",value="127.0.0.2",source="Lab",confidence=100,level="low")]
    doc["rules"] += [dict(yaml="""title: Local TCP test
id: 10aadfa4-ba10-420a-838e-773c2cad519e
logsource: {category: network_connection, product: windows}
detection:
  local:
    DestinationIp|cidr: 127.0.0.0/8
    EventType: etw_tcp_connect
    Initiated: true
    Protocol: tcp
  condition: local
level: low
""")]
    path=root/"live-intel.json"
    path.write_text(json.dumps(doc),encoding="utf8")
    return path


def verify_live(hunt,pid,burst=True):
    data=groups(hunt)
    assert hunt["stats"]["inspections"] == 1 and not hunt["stats"]["source_limited"]
    assert data["OWN-HASH"]["count"] == 1
    assert data["LAB-DNS"]["count"] >= 1
    assert ("LOCAL-UDP" in data)==burst
    assert next(g["count"] for g in hunt["groups"] if g.get("category")=="network_connection")== (18 if burst else 4)
    assert all(x["pid"]==pid for g in data.values() for x in g["samples"])
    return {k:g["count"] for k,g in data.items()}


def live(exe,root):
    db=root/"own.sqlite3"
    pack=live_pack(root)
    for i,burst in enumerate([False,True],1):
        child=actor(burst)
        try:
            with subprocess.Popen([exe,"--db",db,"observe",str(child.pid),"--seconds","6","--intel",pack],
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                time.sleep(1.3)
                child.stdin.write("go\n")
                child.stdin.flush()
                stdout,err=proc.communicate(timeout=20)
                assert proc.returncode==0,err.decode(errors="replace")
            assert child.communicate("end\n",timeout=6)[0].strip()=="done" and child.returncode==0
            item=json.loads(stdout)
            hunt=item["intelligence"]
            counts=verify_live(hunt,child.pid,burst)
            assert counts==verify_live(call(exe,db,"hunt","--sessions",str(i),"--intel",pack),child.pid,burst)
            with closing(sqlite3.connect(db)) as c:
                events={v["sequence"]:v for (body,) in c.execute("select body from records where sid=?",(i,))
                        if "sequence" in (v:=json.loads(body))}
            assert sum(v["event"]=="etw_tcp_connect" for v in events.values())== (18 if burst else 4)
            for g in hunt["groups"]:
                for ref in g["samples"]:
                    if ref["seq"] is None:
                        assert g["kind"]=="sha256" and ref["observed"]==item["assessment"]["sha256"]
                    else:
                        e=events[ref["seq"]]
                        assert (e["pid"],e["event_unix_us"],e["event"])==(child.pid,ref["ts"],ref["event"])
            print("PASS live ETW",i,"events",len(events),"stats",hunt["stats"],"total",hunt["total"],flush=True)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
    assert call(exe,db,"baselines")["total"]==0
    assert call(exe,db,"verify")["profiles_verified"]==2


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("exe",type=Path)
    ap.add_argument("--previous",type=Path)
    ap.add_argument("--live",action="store_true")
    a=ap.parse_args()
    assert __debug__
    with tempfile.TemporaryDirectory(prefix="intel09-",dir=Path("target").resolve()) as folder:
        root=Path(folder)
        demo(a.exe,root)
        invalid(a.exe,root)
        store(a.exe,root,a.previous)
        if a.live:
            live(a.exe,root)


if __name__=="__main__":
    main()
