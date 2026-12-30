"""Benign local v0.7 acceptance. Targets only its own Python children.
No driver, elevation, external lookup, system change or executable launch
from inspected data. All files belong to a fresh test directory.
"""
from contextlib import closing
from pathlib import Path
from hashlib import sha256
import argparse
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from history import call


def check(exe,*args,fail=False):
    p=subprocess.run([exe,*args],capture_output=True,timeout=25)
    if fail:
        assert p.returncode and not p.stdout, (args,p.returncode)
        return
    assert p.returncode==0, p.stderr.decode(errors="replace")
    return json.loads(p.stdout)


def files(exe,root):
    signature_types=set()
    for name in ["cmd.exe","kernel32.dll","notepad.exe",sys.executable,exe]:
        path=Path(os.environ["SystemRoot"])/"System32"/name
        digest=sha256(path.read_bytes()).hexdigest()
        a=check(exe,"--inspect",path,"--expect-sha256",digest.upper())
        assert a["hash_match"] and a["sha256"]==digest and a["pe"]
        sig=a["signature"]
        assert sig["cache_only"] and not sig["revocation_checked"]
        if path==exe:
            assert sig["state"]=="unsigned" and "unsigned_pe" in {s["code"] for s in a["signals"]}
        else:
            assert sig["state"]=="trusted" and sig["subject"] and sig["issuer"] and sig["status"]=="0x00000000"
            signature_types.add(sig["method"])
        print(path.name,sig["state"],sig["method"],"SHA-256 OK",flush=True)
    assert signature_types=={"catalog_sha256","embedded"}
    own=check(exe,"--inspect-pid",str(os.getpid()))
    assert own["process"]["pid"]==os.getpid() and own["process"]["birth"]
    assert own["sha256"]==sha256(Path(sys.executable).read_bytes()).hexdigest()
    # An inert, non-executed copy with changed resources for the failure case.
    fixture=bytearray(Path(sys.executable).read_bytes())
    label="FileDescription".encode("utf-16le")
    offset=fixture.index(label)
    fixture[offset:offset+2]=b"X\x00"
    changed=root/"changed.bin"
    changed.write_bytes(fixture)
    broken=check(exe,"--inspect",changed,"--expect-sha256",own["sha256"])
    assert broken["hash_match"] is False and broken["signature"]["state"]=="bad_digest",broken["signature"]
    assert broken["score"]==100
    dest=root/"chosen.json"
    a=check(exe,"--inspect","Example-marker.txt","--yara","Example.yar","--out",dest)
    assert a==json.loads(dest.read_bytes())
    assert [m["rule"] for m in a["yara"]["matches"]]==["ST_Test_Marker","Example_Local_Tag"]
    assert a["yara"]["matches"][0]["offsets"][0][1]==0
    assert a["yara"]["sets"][1]["sha256"]==sha256(Path("Example.yar").read_bytes()).hexdigest()
    assert b"HARMLESS" not in dest.read_bytes()
    check(exe,"--inspect","Example.yar","--out",dest,fail=True)
    assert a==json.loads(dest.read_bytes())
    check(exe,"--inspect","Example.yar","--expect-sha256","bad",fail=True)
    check(exe,"--inspect-pid","0",fail=True)
    check(exe,"--inspect",r"\\localhost\ADMIN$\example",fail=True)
    check(exe,"--inspect","Example-marker.txt:alternate",fail=True)
    check(exe,"--inspect","NUL",fail=True)
    for source in ['include "Example.yar"',"rule invalid {","a"*65537]:
        invalid=root/"invalid.yar"
        invalid.write_text(source,encoding="utf8")
        check(exe,"--inspect","Example-marker.txt","--yara",invalid,fail=True)
    large=root/"over-limit.dat"
    with large.open("xb") as out:
        out.truncate(128*1024*1024+1)
    check(exe,"--inspect",large,fail=True)
    print("PID, bad digest, independent hashes, YARA, no overwrite, invalid inputs: OK",flush=True)


def traffic(burst):
    assert input()=="go"
    socket.getaddrinfo("localhost",None)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.settimeout(2)
        listener.listen(2)
        for _ in range(18 if burst else 4):
            with socket.create_connection(listener.getsockname(),2) as client,listener.accept()[0] as peer:
                client.sendall(b"local")
                assert peer.recv(8)==b"local"
    for host in (["127.0.0.1","127.0.0.2"] if burst else ["127.0.0.1"]):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.bind((host,0))
            udp.sendto(b"local",udp.getsockname())
            assert udp.recv(8)==b"local"
    print("done",flush=True)
    assert input()=="end"


def actor(burst=False):
    return subprocess.Popen([sys.executable,"-B","-S",__file__,"--actor",str(int(burst))],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)


def observe(exe,db,burst=False):
    child=actor(burst)
    try:
        with subprocess.Popen([exe,"--db",db,"observe",str(child.pid),"--seconds","6"],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            time.sleep(1.4)
            child.stdin.write("go\n")
            child.stdin.flush()
            stdout,err=proc.communicate(timeout=18)
            assert proc.returncode==0,err.decode(errors="replace")
        assert child.communicate("end\n",timeout=5)[0].strip()=="done" and child.returncode==0
        result=json.loads(stdout)
        assert result["assessment"]["process"]["pid"]==child.pid
        b=result["behavior"]
        print("session",result["sid"],b["state"],"baseline",b["samples"],"peaks",
              {k:v["peak"] for k,v in b["peaks"].items()},"flags",b["total"],result["blocked"],flush=True)
        assert b["peaks"]["tcp"]["peak"]==(18 if burst else 4)
        assert b["peaks"]["udp"]["peak"]==(2 if burst else 1)
        assert b["peaks"]["dns"]["peak"]>=1
        return result
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=4)


def prepare(exe,db):
    for i in range(3):
        p=observe(exe,db)
        assert p["behavior"]["samples"]==i and p["behavior"]["state"]=="learning"
        assert p["can_learn"] and p["learned_us"] is None
        sid=str(p["sid"])
        learned=call(exe,db,"learn",sid)
        assert learned["learned_us"] and call(exe,db,"learn",sid)==learned
    assert call(exe,db,"baselines")["total"]==3


def baseline(exe,root):
    db=root/"lab.sqlite3"
    run=lambda *a,**kw:call(exe,db,*a,**kw)
    prepare(exe,db)
    control=observe(exe,db)
    assert control["behavior"]["state"]=="ready" and control["behavior"]["total"]==0
    assert control["prior"]=={"same_hash":3,"path_changed":False}
    spike=observe(exe,db,True)
    sid=str(spike["sid"])
    assert run("profile",sid)==spike and spike["behavior"]["samples"]==3
    hits=spike["behavior"]["findings"]
    assert any(r["code"]=="burst" and r["kind"]=="tcp" and r["threshold"]==9 for r in hits)
    assert any(r["code"]=="novel" and r["kind"]=="udp" and "127.0.0.2" in r["value"] for r in hits)
    for hit in hits:
        row=run("search","--session",sid,"--seq",str(hit["seq"]))
        assert row["total"]==1
        assert row["items"][0]["ts"]==hit["ts"]
    assert run("profiles","--sha256",spike["assessment"]["sha256"])["total"]==5
    assert run("profiles","--sha256","0"*64)["total"]==0
    assert run("verify")["profiles_verified"]==5
    assert run("unlearn","1")["learned_us"] is None
    assert run("profile",sid)["behavior"]["state"]=="learning"
    run("learn","1")
    assert run("profile",sid)==spike
    assert run("profile","1")["behavior"]["samples"]==0
    run("import","--demo")
    run("learn","6",fail=True)
    assert run("profiles")["total"]==5
    print("baseline enrollment, holdout, evidence, withdrawal, order and import exclusion: OK",flush=True)
    for fmt in ["html","json"]:
        out=root/("review."+fmt)
        meta=run("report","--sessions",sid,"--out",out,"--notes","<script>not a tag</script>")
        assert meta["sha256"]==sha256(out.read_bytes()).hexdigest()
        if fmt=="json":
            report=json.loads(out.read_bytes())
            assert report["profiles"]==[spike]
            refs={v["seq"] for v in report["evidence"] if v["sid"]==spike["sid"]}
            assert all(h["seq"] in refs and h.get("first_seq",h["seq"]) in refs for h in hits)
            assert all(e["sid"]==spike["sid"] for e in report["evidence"])
        else:
            text=out.read_text("utf8")
            assert "<script>" not in text and "程序信譽及行為基線" in text
            assert "127.0.0.2" in text and spike["assessment"]["sha256"] in text
    with closing(sqlite3.connect(db)) as con:
        con.execute("UPDATE inspections SET assessment=json_set(assessment,'$.score',99) WHERE sid=?",[sid])
        con.commit()
    run("verify",fail=True)
    run("profile",sid,fail=True)
    run("report","--sessions",sid,"--out",root/"invalid.json",fail=True)
    assert not (root/"invalid.json").exists()
    print("scoped HTML/JSON reports and tamper rejection: OK",flush=True)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    if sys.argv[1:2]==["--actor"]:
        traffic(bool(int(sys.argv[2])))
    else:
        parser=argparse.ArgumentParser()
        parser.add_argument("exe",type=Path)
        parser.add_argument("--files",action="store_true")
        args=parser.parse_args()
        with tempfile.TemporaryDirectory(dir=Path("target").resolve(),prefix="gui07-") as folder:
            cli=args.exe.resolve()
            root=Path(folder)
            files(cli,root)
            if not args.files:
                baseline(cli,root)
