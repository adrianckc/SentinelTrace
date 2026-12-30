"""Windows native integration fixture. Only touch a fresh target subfolder and temporary HKCU keys."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import winreg
from collections import Counter

REG_DATA="ST03_PRIVATE_TEST_VALUE"
FILE_DATA=b"ST03_FILE_PAYLOAD_MUST_NOT_APPEAR"

def wait(path,timeout):
    until=time.monotonic()+timeout
    while not path.exists() and time.monotonic()<until:
        time.sleep(.05)
    assert path.exists(),path.name

def exercise(folder,role):
    name="ST03-"+folder.name+"-"+role
    a,b=folder/(name+".txt"),folder/(name+".renamed")
    key="Software\\"+name
    with a.open("xb",buffering=0) as f:
        f.write(FILE_DATA)
        os.fsync(f.fileno())
    try:
        with a.open("rb",buffering=0) as f:
            assert f.read(64)==FILE_DATA
        a.rename(b)
        assert b.read_bytes()==FILE_DATA
    finally:
        for path in [a,b]:
            if path.exists():
                path.unlink()
    try:
        winreg.OpenKey(winreg.HKEY_CURRENT_USER,key).Close()
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("unexpected key collision")
    h=winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,key,0,winreg.KEY_READ|winreg.KEY_WRITE)
    try:
        with h:
            winreg.SetValueEx(h,"TestLabel",0,winreg.REG_SZ,REG_DATA)
            assert winreg.QueryValueEx(h,"TestLabel")[0]==REG_DATA
            winreg.DeleteValue(h,"TestLabel")
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER,key)
    socket.getaddrinfo("localhost",None)
    with socket.socket() as server, socket.socket() as client:
        server.settimeout(2)
        client.settimeout(2)
        server.bind(("127.0.0.1",0))
        server.listen(1)
        client.connect(server.getsockname())
        peer,_=server.accept()
        peer.close()
        tcp=server.getsockname()[1]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        u.settimeout(2)
        u.bind(("127.0.0.1",0))
        udp=u.getsockname()[1]
        u.sendto(b"ok",u.getsockname())
        assert u.recv(10)==b"ok"
    (folder/(role+".json")).write_text(json.dumps(dict(pid=os.getpid(),tcp=tcp,udp=udp,name=name)))
    
def verify(folder, *, detected=False):
    text=(folder/"timeline.jsonl").read_text(encoding="utf8")
    assert REG_DATA not in text and FILE_DATA.decode() not in text
    lines=list(map(json.loads,text.splitlines()))
    assert lines[0]["event"]=="timeline_start"
    stats=lines[-1]
    rows=lines[1:-1]
    if detected:
        # v0.4 test independently validates the decisions and their references.
        rows=[r for r in rows if r["event"] not in ("alert","detection_stats")]
    print("stats",stats)
    print("events",dict(Counter(r["event"] for r in rows)))
    assert stats["event"]=="timeline_stats" and stats["events"]==len(rows)
    assert all(stats[k]==0 for k in ["events_lost","queue_dropped","buffers_lost"])
    assert [r["sequence"] for r in rows]==list(range(1,len(rows)+1))
    high=0
    for r in rows:
        assert r["late"]==(r["event_unix_us"]<high)
        high=max(high,r["event_unix_us"])
    root=lines[0]["root_pid"]
    nodes={r["pid"]:r for r in map(json.loads,(folder/"tree.jsonl").read_text(encoding="utf-8-sig").splitlines())}
    for role in ["root","child"]:
        f=json.loads((folder/(role+".json")).read_text())
        pid,name=f["pid"],f["name"]
        owned=[r for r in rows if r["pid"]==pid]
        files={r["event"] for r in owned if name in (r.get("path") or "")}
        reg={r["event"] for r in owned if name.lower() in r.get("key","").lower() and r["status"]==0}
        print(role,"categories",dict(Counter(r["category"] for r in owned)),"file",sorted(files),"registry",sorted(reg),flush=True)
        assert owned and all(r["actor"]["pid"]==pid and r["actor"]["birth"]==nodes[pid]["birth"] for r in owned)
        assert all(r["actor"]["name"].lower()==nodes[pid]["name"].lower() for r in owned)
        assert all(r["actor"]["depth"]==int(role=="child") for r in owned)
        if role=="child":
            assert nodes[pid]["parent_pid"]==root
            assert all(r["actor"]["parent_birth"]==nodes[root]["birth"] for r in owned)
            assert any(r["event"]=="process_start" for r in owned)
        else:
            assert pid==root
        assert any(r["event"]=="process_exit" and r["exit_code"]==0 for r in owned)
        assert {"file_open","file_create","file_write","file_read","file_rename","file_delete"}<=files
        assert any(r["event"]=="file_write" and r["bytes"]==len(FILE_DATA) and name in (r["path"] or "") for r in owned)
        assert any(r["event"]=="file_rename" and (r["path"] or "").endswith(name+".renamed") for r in owned)
        assert {"registry_create","registry_set_value","registry_query_value","registry_delete_value","registry_delete"}<=reg
        assert all(any(r["event"]==kind and r["value_name"]=="TestLabel" and name.lower() in r["key"].lower() and r["status"]==0 for r in owned)
                   for kind in ("registry_set_value","registry_query_value","registry_delete_value"))
        assert any(r["event"]=="etw_tcp_connect" and r["remote"]=="127.0.0.1:"+str(f["tcp"]) for r in owned)
        assert any(r["event"]=="etw_udp_send" and r["remote"]=="127.0.0.1:"+str(f["udp"]) for r in owned)
        assert any(r["event"]=="etw_dns_query" and r["query"].lower()=="localhost" for r in owned)
        assert any(r["event"]=="etw_dns_result" and r["query"].lower()=="localhost" for r in owned)
        assert not list(folder.glob(name+".*"))
        try:
            winreg.OpenKey(winreg.HKEY_CURRENT_USER,"Software\\"+name).Close()
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("test key still present")
    assert all(r["pid"] in nodes for r in rows)
    print("PASS live tree, five categories per process, lifecycle, identity, ordering, privacy and cleanup")

if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    mode=sys.argv[1]
    folder=Path(sys.argv[2]).resolve()
    assert folder.parent==Path("target").resolve() and folder.name.startswith("v03-")
    if mode=="root":
        wait(folder/"start",100)
        exercise(folder,"root")
        subprocess.run([sys.executable,"-S",__file__,"child",str(folder)],check=True,timeout=10)
    elif mode=="child":
        exercise(folder,"child")
        wait(folder/"finish",5)
    elif mode=="verify":
        verify(folder)
