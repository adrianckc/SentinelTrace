"""Run one documented Windows GUI scenario. Timeline and packet each ask for UAC.
The driver only operates controls in its own normal-integrity WebView2 window.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from desktop_driver import desktop, file_action
from desktop_ui import ready, choose
from desktop_history import open_library, select, export, wait
from history import call
import detection_windows
import timeline_windows
from packet_lab import QUERY, ANSWER, TCP_QUERY, TCP_ANSWER, exact


def configure(p, mode, seconds, pid=None):
    ready(p,"timeline")
    p.click("#start")
    p.wait_for_function("() => sources.length>0")
    p.click(f"#modes [data-mode={mode}]")
    p.fill("#seconds",str(seconds))
    if pid is not None:
        p.fill("#target",str(pid))
        p.locator("#candidates .on").first.click()
        assert p.evaluate("chosen.pid")==pid and not p.is_checked("#all")
        assert p.evaluate("!!chosen.birth")
    assert p.evaluate("mode")==mode


def start(p, mode):
    before=p.evaluate("session.id")
    p.click("#begin")
    p.wait_for_function("id=>session.id!==id || !document.getElementById('toast').hidden || !document.getElementById('captureMsg').hidden",
                        arg=before,timeout=12000)
    if p.evaluate("session.id")==before:
        raise RuntimeError("GUI rejected config",p.locator("#toast").text_content(),p.locator("#captureMsg").text_content())
    # The collector's 9/14 second clock starts after consent. Allow Windows
    # and the user to finish the separate UAC interaction first.
    p.wait_for_function("() => session.meta.state!=='starting'",timeout=180000 if mode!="basic" else 15000)
    assert p.evaluate("session.meta.kind")==mode
    if p.evaluate("session.meta.state")!="running":
        raise RuntimeError("capture start",p.evaluate("session.meta.error"))
    assert p.is_visible("#stop") and p.is_visible("#pause")
    print("collector ready:",mode,flush=True)


def finished(p):
    p.wait_for_function("()=>finished()",timeout=23000)
    state=p.evaluate("session.meta.state")
    print("capture",state,p.evaluate("""()=>({records:session.offset,events:session.rows.length,
                  elapsed:session.meta.elapsed,alerts:session.alerts.length})"""),flush=True)
    if state!="done":
        raise RuntimeError("capture",p.evaluate("session.meta.error"))


def basic(exe, root, close=False, db=None):
    db=db or root/"lab.sqlite3"
    cli=exe.with_name("sentineltrace.exe")
    actor=subprocess.Popen([sys.executable,"-B","-S","tests/desktop_traffic.py",str(root)])
    try:
        timeline_windows.wait(root/"listener",6)
        listener=int((root/"listener").read_text())
        with desktop(exe,"--db",db) as (p,proc):
            configure(p,"basic",18,actor.pid)
            if not close:
                p.check("#persist")
            start(p,"basic")
            p.wait_for_function("()=>session.rows.some(r=>r.event==='process_present')")
            assert p.evaluate("session.header.network_etw"), p.evaluate("session.meta.note")
            assert p.evaluate("session.actors.size")==1
            if close:
                assert p.evaluate("busy()")
                print("closing test window during capture",flush=True)
                return
            p.click("#pause")
            assert p.evaluate("paused")
            at=p.evaluate("session.rows.length")
            (root/"go").touch()
            timeline_windows.wait(root/"ports",4)
            tcp,udp=json.loads((root/"ports").read_text())
            p.wait_for_function("""()=>waiting.some(e=>e.event==='etw_tcp_connect') &&
                                 waiting.some(e=>e.event==='etw_udp_send')""",timeout=6800)
            assert p.evaluate("session.rows.length")==at
            p.click("#pause")
            p.wait_for_function("()=>!paused && !waiting.length")
            p.fill("#query","tcp && event == etw_tcp_connect")
            p.wait_for_function("()=>shown.length===4")
            assert p.evaluate("shown.every(r=>!r.actor && r.pid==="+str(actor.pid)+")")
            choose(p,"overview")
            assert p.evaluate("session.net>=5") and p.is_visible("#chart")
            p.click("#stop")
            finished(p)
            assert p.evaluate("!!session.meta.archive_id && session.saved")
            sid=str(p.evaluate("session.meta.archive_id"))
            assert call(cli,db,"verify")["integrity"]=="ok"
            f=root/"basic.jsonl"
            file_action(p,proc,"#save",f)
            data=[json.loads(row) for row in f.read_bytes().splitlines()]
            header,stats=data[0],data[-1]
            records=data[1:-1]
            assert header["pid"]==actor.pid and header["event"]=="basic_start"
            assert stats["event"]=="basic_stats" and stats["samples"]>=2
            assert stats["verified_until_us"]>=max(r["event_unix_us"] for r in records if r["event"]=="etw_tcp_connect")
            saved=call(cli,db,"search","--session",sid,"--category","network","--q","etw_tcp_connect")
            assert saved["total"]==4 and all(r["birth"]==header["birth"] and r["pid"]==actor.pid for r in saved["items"])
            assert stats["events"]==len(records)
            assert all(stats["network_etw"][key]==0 for key in ["queue_dropped","buffers_lost","events_lost"])
            assert all(r["sequence"]==i and r["pid"]==actor.pid for i,r in enumerate(records,1))
            assert any(r["event"]=="socket_present" and r["local"]=="127.0.0.1:"+str(listener) and
                       r["owner_status"]=="matched" and r["actor"]["birth"]==header["birth"] for r in records)
            assert {int(r["local"].split(":")[-1]) for r in records if r["event"]=="etw_tcp_connect" and
                    r["remote"]=="127.0.0.1:"+str(listener)} == set(tcp)
            assert any(r["event"]=="etw_udp_send" and r["remote"]=="127.0.0.1:"+str(udp) for r in records)
            assert {"etw_dns_query","etw_dns_result"}<={r["event"] for r in records if r.get("query","").lower()=="localhost"}
            before=p.evaluate("session.id")
            file_action(p,proc,"#open",f,save=False)
            ready(p,"basic",before)
            assert p.evaluate("session.rows.map(r=>r.raw)")==records
            print("PASS normal privilege live PID scope, pause/resume, four short TCP, UDP, DNS, stop, loss=0, snapshot export/reopen",
                  dict(Counter(r["event"] for r in records)),flush=True)
    finally:
        (root/"end").touch()
        assert actor.wait(timeout=6)==0


def cross(exe,root):
    db=root/"lab.sqlite3"
    cli=exe.with_name("sentineltrace.exe")
    for _ in range(2):
        with tempfile.TemporaryDirectory(prefix="gui07-",dir=root.parent) as folder:
            basic(exe,Path(folder),db=db)
    listed=call(cli,db,"sessions")
    assert listed["total"]==2 and all(s["origin"]=="live" for s in listed["items"])
    domains=call(cli,db,"related","--kind","dns")
    assert any(s["sources"]==2 and s["value"]=="localhost" for s in domains["items"])
    with desktop(exe,"--db",db) as (p,proc):
        ready(p,"timeline")
        open_library(p,2)
        select(p,1,2)
        p.click('[data-tab=related]')
        wait(p,"related")
        p.locator("tr[data-kind=dns]").filter(has_text="localhost").locator(".hRestore").click()
        wait(p,"search")
        assert set(p.evaluate("hist.result.items.map(i=>i.sid)"))=={1,2}
        assert all(n=="dns" for n in p.evaluate("hist.result.items.map(i=>i.category)"))
        export(p,proc,root/"cross.json","本機跨階段驗收","一般權限環回活動")
    report=json.loads((root/"cross.json").read_bytes())
    assert report["events"]==listed["totals"]["events"] and report["related"]["total"]>=1
    assert call(cli,db,"verify")["sessions_verified"]==2
    print("PASS cross-session recurrence on two live sessions",report["events"],"events and",report["related"]["total"],"pivots",flush=True)


def timeline(exe,cli,root):
    actor=subprocess.Popen([sys.executable,"-B","-S","tests/detection_windows.py","root",str(root)])
    try:
        with desktop(exe,"--db",root/"lab.sqlite3") as (p,proc):
            configure(p,"timeline",14,actor.pid)
            p.check("#persist")
            assert p.is_checked("#inspectImage")
            start(p,"timeline")
            p.wait_for_function("()=>session.rows.length>0")
            assert p.evaluate("session.header.root_pid")==actor.pid
            begin=time.monotonic()
            (root/"start").touch()
            try:
                timeline_windows.wait(root/"child.json",5)
                tree=subprocess.check_output([str(cli),"--tree","--pid",str(actor.pid),"--json"],timeout=3)
                (root/"tree.jsonl").write_bytes(tree)
                p.wait_for_function("()=>session.alerts.length>=3 && document.getElementById('alertBadge').textContent==='3'",timeout=7500)
                latency=round((time.monotonic()-begin)*1000)
                assert actor.poll() is None and p.evaluate("session.meta.state")== "running"
                print("3 alerts visible on GUI while parent and child alive after",latency,"ms",flush=True)
                choose(p,"alerts")
                p.click("#queue [data-rule=ST-007]")
                p.click("#allEvidence")
                assert p.evaluate("shown.map(r=>r.event)")==["file_write","process_start","file_read",
                    "registry_set_value","etw_dns_query","etw_tcp_connect"]
                nodes={r["pid"]:r["birth"] for r in map(json.loads,tree.splitlines())}
                # Windows can attach a console host to a new Python process.
                # Every displayed identity must be in the independent subtree.
                observed=p.evaluate("Array.from(session.actors.values(),x=>[x.actor.pid,x.actor.birth])")
                assert len(observed)>=2 and dict(observed)==nodes
            finally:
                (root/"finish").touch()
                assert actor.wait(timeout=6)==0
                finished(p)
                file_action(p,proc,"#save",root/"timeline.jsonl")
                assert p.evaluate("session.meta.archive_id===1 && session.saved && !session.meta.archive_error")
            p.click("#backFromLens")
            file_action(p,proc,"#saveEvidence",root/"evidence.json")
            evidence=json.loads((root/"evidence.json").read_bytes())
            assert evidence["complete"] and len(evidence["records"])==6
            assert evidence["alert"]["rule_id"]=="ST-007"
            assert evidence["detection"]==p.evaluate("session.detect")
            assert evidence["summary"]==p.evaluate("session.stats")
        profile=call(cli,root/"lab.sqlite3","profile","1")
        image=profile["assessment"]
        assert image["process"]["pid"]==actor.pid and image["process"]["birth"]==nodes[actor.pid]
        assert image["sha256"]==hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
        assert image["signature"]["state"]=="trusted" and not image["yara"]["matches"]
        assert not profile["can_learn"] and "alert" in profile["blocked"]
        peaks={k:v["peak"] for k,v in profile["behavior"]["peaks"].items()}
        assert peaks["child"]>=1 and peaks["file"]>=16 and peaks["registry"]>=1 and peaks["tcp"]>=1 and peaks["dns"]>=1,peaks
        print("PASS root assessment, signature, SHA-256 and behavior features",peaks,"blocked",profile["blocked"],flush=True)
        detection_windows.verify(root)
        print("PASS real desktop alert drilldown and exported 6-record evidence bundle",flush=True)
    finally:
        (root/"finish").touch()
        (root/"start").touch()
        actor.wait(timeout=18)


def local_exchange(tcp,udp):
    for _ in range(3):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u, socket.socket() as t:
            u.settimeout(2)
            t.settimeout(2)
            u.bind(("127.0.0.1",0))
            u.connect(udp.getsockname())
            u.send(QUERY)
            payload,remote=udp.recvfrom(1024)
            assert payload==QUERY and remote==u.getsockname()
            udp.sendto(ANSWER,remote)
            assert u.recv(1024)==ANSWER
            t.bind(("127.0.0.1",0))
            t.connect(tcp.getsockname())
            with tcp.accept()[0] as peer:
                peer.settimeout(2)
                t.sendall(TCP_QUERY)
                assert exact(peer,len(TCP_QUERY))==TCP_QUERY
                peer.sendall(TCP_ANSWER)
                assert exact(t,len(TCP_ANSWER))==TCP_ANSWER
        time.sleep(.18)


@contextmanager
def available_loopback_pair(ip):
    # Windows can allocate a TCP ephemeral port that is unavailable to UDP.
    # Reserve both before showing UAC, retrying only the bind operation.
    for attempt in range(32):
        with socket.socket() as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            tcp.bind((ip,0))
            port=tcp.getsockname()[1]
            try:
                udp.bind((ip,port))
            except OSError as e:
                if e.winerror not in (10013,10048) or attempt==31:
                    raise
                continue
            tcp.listen(2)
            yield tcp,udp,port
            return

def packet(exe,root):
    ip="127.0.0.1"
    with available_loopback_pair(ip) as (tcp,udp,port):
        tcp.settimeout(2)
        udp.settimeout(2)
        print("Loopback port",port,flush=True)
        (root/"port.txt").write_text(str(port))
        with desktop(exe,"--db",root/"lab.sqlite3") as (p,proc):
            configure(p,"packet",9)
            p.select_option("#iface",ip)
            p.fill("#peer",ip)
            p.fill("#port",str(port))
            p.fill("#dnsPort",str(port))
            p.check("#pairProcess")
            p.fill("#target",str(os.getpid()))
            p.locator("#candidates .on").first.click()
            assert p.evaluate("chosen.pid")==os.getpid()
            p.check("#persist")
            start(p,"packet")
            local_exchange(tcp,udp)
            print("Completed three local UDP and TCP DNS exchanges",flush=True)
            p.wait_for_function("()=>session.rows.length>0 || finished()",timeout=13200)
            if p.evaluate("busy()"):
                p.wait_for_selector(".hexRow")
                print("Live frames visible before timeout",p.evaluate("session.rows.length"),flush=True)
            finished(p)
            counts=p.evaluate("""()=>[session.rows.filter(r=>r.protocol==='TCP').length,
             session.rows.filter(r=>r.protocol==='UDP').length, session.rows.filter(r=>r.query==='sentinel.test').length]""")
            assert p.evaluate("""port=>session.rows.every(r=>r.src.ip==='127.0.0.1'&&r.dst.ip==='127.0.0.1'&&
                               (r.src.port===port||r.dst.port===port))""",port)
            assert p.evaluate("session.rows.every(r=>!r.raw.decoded.payload_bytes||r.query==='sentinel.test')")
            file_action(p,proc,"#save",root/"packets.pcapng")
            print("Observed TCP, UDP, DNS",counts,flush=True)
            assert counts[0]>0 and counts[1]>0 and counts[2]>=12
            assert p.evaluate("session.meta.archive_id===1 && session.saved && session.meta.companion")
            p.wait_for_function("()=>session.hasLinks && !hist.pending")
            print("Observed pairing counts",p.evaluate("[session.matched,session.ambiguous,session.rows.length-session.matched-session.ambiguous]"),flush=True)
            assert p.evaluate("""pid=>session.rows.every(r=>r.link?.state==='matched' && r.link.pid===pid &&
              r.link.method==='bracketed_etw' && r.link.peer_sid===2)""",os.getpid())
            p.click(".pairLine")
            p.get_by_role("button",name="查看來源事件").click()
            p.wait_for_function("()=>session.meta.archive_id===2 && finished() && page==='events'")
            assert p.evaluate("selected.pid")==os.getpid() and p.evaluate("selected.event.startsWith('etw_')")
            print("PASS native IPv4 capture, live hex, scoped endpoints and PCAPNG export",flush=True)


def main():
    args=argparse.ArgumentParser()
    args.add_argument("desktop",type=Path)
    args.add_argument("mode",choices=("basic","close","cross","timeline","packet"))
    args.add_argument("--sha256",help="Required for a UAC test")
    a=args.parse_args()
    exe=a.desktop.resolve()
    cli=exe.with_name("sentineltrace.exe")
    assert not ctypes.windll.shell32.IsUserAnAdmin(), "Run from an ordinary console"
    assert subprocess.check_output([cli,"--version"]).strip()==b"sentineltrace 1.1.2"
    if a.mode in ("basic","close","cross"):
        with tempfile.TemporaryDirectory(prefix="gui07-",dir=Path("target").resolve()) as folder:
            if a.mode=="cross":
                cross(exe,Path(folder))
            else:
                basic(exe,Path(folder),a.mode=="close")
                if a.mode=="close":
                    assert not (Path(folder)/"lab.sqlite3").exists()
    else:
        assert a.sha256 and hashlib.sha256(exe.read_bytes()).hexdigest()==a.sha256.lower()
        root=Path("target").resolve()/("v09-"+uuid4().hex)
        root.mkdir()
        print("private session",root.name,flush=True)
        if a.mode=="timeline":
            timeline(exe,cli,root)
        else:
            packet(exe,root)
    print("PASS desktop live scenario",a.mode,flush=True)


if __name__=="__main__":
    main()
