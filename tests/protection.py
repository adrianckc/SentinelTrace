"""Windows release acceptance. Only temporary databases and this Python PID."""
import argparse,hashlib,json,os,secrets,shutil,sqlite3,subprocess,tempfile,time
from contextlib import closing
from pathlib import Path

KEY="SENTINELTRACE_DB_PASSPHRASE"
def sha(path):
    return hashlib.sha256(path.read_bytes()).digest()

def call(exe,*args,key=None,pipe=False,fail=False):
    env=os.environ.copy()
    env.pop(KEY,None)
    stdin=b""
    if pipe:
        assert args[0]=="--db" and key is not None
        args=(*args[:2],"--passphrase-stdin",*args[2:])
        stdin=key.encode()+b"\r\n"
    elif key is not None:
        env[KEY]=key
    r=subprocess.run([exe,*map(str,args)],input=stdin,env=env,capture_output=True,timeout=40)
    if key:
        assert key.encode() not in r.stderr+r.stdout
    if fail:
        assert r.returncode and not r.stdout,(args,r.returncode)
        return r.stderr.decode("utf8",errors="replace")
    assert not r.returncode and not r.stderr,(args,r.returncode,r.stderr[:180])
    return json.loads(r.stdout)

def opaque(path,keys):
    data=path.read_bytes()
    assert len(data)>=4096 and not data.startswith(b"SQLite format 3")
    for value in [*keys,"CREATE TABLE","sample-client.exe","Example.ndjson","ST-003","FROM sessions"]:
        for encoding in ("utf8","utf-16le"):
            assert value.encode(encoding) not in data
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as conn:
        try:conn.execute("select * from sqlite_schema").fetchall()
        except sqlite3.DatabaseError:pass
        else:raise AssertionError("ordinary SQLite read the protected file")

def compare_query(args, plain, encrypted):
    # A new hunt evaluates indicator expiry at its own wall-clock second.
    # Bound each timestamp by the actual call, compare every other field.
    start=int(time.time())
    previous=plain()
    middle=int(time.time())
    current=encrypted()
    end=int(time.time())
    if args[0]=="hunt":
        left=previous.pop("as_of_unix_s")
        right=current.pop("as_of_unix_s")
        assert start<=left<=middle<=right<=end, (start,left,middle,right,end)
        assert previous["total"]==current["total"]==59
    assert current==previous, (args,sorted(k for k in current.keys()|previous.keys() if previous.get(k)!=current.get(k)))
    return current

def exercise(exe,previous,root,live=False):
    secure=root/"調查 封存.secure.sqlite3"
    key="測試 only ' "+secrets.token_hex(24)
    bad=secrets.token_urlsafe(28)
    fresh=root/"new.sqlite3"
    run=lambda *a,**k:call(exe,"--db",secure,*a,**k)
    for candidate in ["short"," "*22,"x'"+secrets.token_hex(32)+"'","a\n"+bad,"a"*1025]:
        run("init",key=candidate,pipe=True,fail=True)
        assert not secure.exists()
    run("import","--demo",fail=True)
    run("init",fail=True)
    assert not secure.exists()
    created=call(exe,"--db",fresh,"init",key=key,pipe=True)
    assert created["sessions_verified"]==0 and created["encrypted"] and created["cipher"].split()[0]=="4.22.0" and created["sqlite"]=="3.55.0"
    call(exe,"--db",fresh,"import","--demo",key=key)
    assert call(exe,"--db",fresh,"verify",key=key)["sessions_verified"]==1
    opaque(fresh,[key])
    print("PASS fresh SQLCipher",created["cipher"],"SQLite",created["sqlite"],"empty/create/reopen, required password and ordinary SQLite rejection",flush=True)

    plain=root/"早期 0.9 archive.sqlite3"
    precursor=previous or exe
    if previous: assert subprocess.check_output([previous,"--version"]).strip()==b"sentineltrace 0.9.0"
    for file in ["--demo","Example.network.ndjson","Example.pcapng"]:
        call(precursor,"--db",plain,"import",file,*(() if file=="--demo" else ("--host","test")))
    n=3
    if live:
        profile=call(precursor,"--db",plain,"observe",os.getpid(),"--seconds","2")
        assert profile["sid"]==4
        if profile["can_learn"]:
            call(precursor,"--db",plain,"learn",4)
        n=4
    original=sha(plain)
    assert plain.read_bytes().startswith(b"SQLite format 3")
    b=call(exe,"--db",plain,"encrypt","--out",secure,key=key,pipe=True)
    assert b["sessions_verified"]==n and b["profiles_verified"]==int(live) and b["encrypted"] and b["copied"]
    assert sha(plain)==original
    opaque(secure,[key,bad])
    h=sha(secure)
    for a in [("sessions",),("verify",),("import","--demo")]:
        run(*a,fail=True)
        run(*a,key=bad,fail=True)
        assert sha(secure)==h
    run("init",key=key,fail=True)
    run("snapshot","--out",secure,key=key,fail=True)
    call(exe,"--db",plain,"encrypt","--out",secure,key=key,fail=True)
    assert sha(secure)==h
    for args in [("sessions",),("search","--pairing","matched"),("profiles",),("baselines",),("related","--sessions","2,3","--kind","dns"),("hunt","--sessions","1,2,3","--intel","Example-intel.json")]:
        compare_query(args,lambda:call(exe,"--db",plain,*args),lambda:run(*args,key=key))
    assert run("search","--pairing","matched",key=key)["total"]==39
    assert call(exe,"--webhook","preview","--db",secure,"--sessions","1,2,3",key=key)["data"]["events"]==114
    from mcp_lab import tool,projected
    frames=[tool("list_sessions"),tool("search_events",session=1),tool("search_events",session=3)]
    r=subprocess.run([exe,"--mcp","--db",secure,"--sessions","3"],env={**os.environ,KEY:key},
        input=b"".join(json.dumps(f).encode()+b"\n" for f in frames),capture_output=True,timeout=15)
    assert r.returncode==0 and not r.stderr and key.encode() not in r.stdout
    m=list(map(json.loads,r.stdout.splitlines()))
    assert projected(m[0])["total"]==1 and m[1]["result"]["isError"] and projected(m[2])["total"]==39
    dest=root/"輸出.pcapng"
    run("export","3","--out",dest,key=key)
    assert dest.read_bytes()==Path("Example.pcapng").read_bytes()
    report=root/"公開測試報告.json"
    run("report","--sessions","1,2,3","--out",report,key=key)
    assert key.encode() not in report.read_bytes()
    assert sha(secure)==h and sha(plain)==original
    print("PASS",("v0.9" if previous else "legacy"),"copy,",n,"sessions,",b["profiles_verified"],"profiles, 39 paired packets, queries, exports, webhook and scoped MCP match",flush=True)

    snap=root/"另存 副本.sqlite3"
    run("snapshot","--out",snap,key=key,pipe=True)
    assert sha(snap)!=h and snap.read_bytes()[:16]!=secure.read_bytes()[:16]
    assert call(exe,"--db",snap,"verify",key=key)["sessions_verified"]==n
    opaque(snap,[key])
    invalid=root/"damaged.secure.sqlite3"
    damaged=bytearray(snap.read_bytes())
    damaged[4100]^=1
    invalid.write_bytes(damaged)
    call(exe,"--db",invalid,"verify",key=key,fail=True)
    safe=root/"never-created.secure.sqlite3"
    call(exe,"--db",invalid,"snapshot","--out",safe,key=key,fail=True)
    assert not safe.exists()
    for sql in ["UPDATE records SET body='{}' WHERE sid=1 AND pos=3","CREATE TABLE unknown(i INTEGER)"]:
        broken=root/("invalid-"+sql[:3]+".sqlite3")
        shutil.copyfile(plain,broken)
        with closing(sqlite3.connect(broken)) as db:
            db.execute(sql)
            db.commit()
        call(exe,"--db",broken,"encrypt","--out",safe,key=key,fail=True)
        assert not safe.exists()
    side=Path(str(safe)+"-wal")
    side.write_bytes(b"preserve")
    run("snapshot","--out",safe,key=key,fail=True)
    assert not safe.exists() and side.read_bytes()==b"preserve"
    assert not list(root.glob(".sentinel-*")) and sha(secure)==h and sha(plain)==original
    if live:
        call(exe,"--db",snap,"observe",os.getpid(),"--seconds",2,key=key)
        assert call(exe,"--db",snap,"verify",key=key)["profiles_verified"]==2
        opaque(snap,[key])
        print("PASS own PID observed to protected database, assessments and live writes",flush=True)
    print("PASS wrong/absent key, duplicate output, independent encrypted snapshot, corruption, unexpected tables and stale sidecar refusal",flush=True)

if __name__=="__main__":
    assert __debug__
    ap=argparse.ArgumentParser()
    ap.add_argument("exe",type=Path)
    ap.add_argument("--previous",type=Path)
    ap.add_argument("--live",action="store_true")
    a=ap.parse_args()
    with tempfile.TemporaryDirectory(dir="target",prefix="v10-") as t:
        exercise(a.exe.resolve(),a.previous.resolve() if a.previous else None,Path(t).resolve(),a.live)
