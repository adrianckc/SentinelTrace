"""Bounded UI stress and small-window checks with generated data, no live capture."""
import json
from pathlib import Path
import sys
import tempfile
import time

from desktop_driver import desktop
from desktop_ui import choose,query,ready
from history_limits import bulk_pairing


def generate(path):
    with path.open("x",encoding="utf-8") as f:
        def send(**fields):
            f.write(json.dumps(fields,separators=(",",":"))+"\n")
        epoch=1_750_000_000_000_000
        send(event="basic_start",pid=42,birth="seq:1",event_unix_us=epoch,network_etw=True,interval_ms=400)
        for i in range(1,50_002):
            send(event="etw_dns_query",category="dns",pid=42,sequence=i,event_unix_us=epoch+i*1000,
                 query="fixture."+str(i)+".test",qtype=1,status=None)
        send(event="basic_stats",events=50_001,samples=1,network_etw=dict(events_lost=0,buffers_lost=0,queue_dropped=0))


def run(exe):
    with tempfile.TemporaryDirectory(prefix="gui05-",dir=Path("target").resolve()) as root:
        path=Path(root)/"bounded.jsonl"
        generate(path)
        start=time.monotonic()
        with desktop(exe,"--open",path) as (page,proc):
            page.wait_for_function("() => typeof session!=='undefined' && session.id>0 && finished()",timeout=60000)
            elapsed=round(time.monotonic()-start,2)
            assert page.evaluate("session.meta.state")== "error" and "50,000" in page.locator("#notice").inner_text()
            assert page.evaluate("[session.offset,session.rows.length]")==[50_000,49_999]
            assert page.evaluate("session.rows.every((r,i)=>r.seq===i+1 && r.query==='fixture.'+(i+1)+'.test')")
            choose(page,"events")
            page.locator("#grid").focus()
            page.keyboard.press("End")
            assert page.evaluate("selected.seq")==49_999
            assert page.locator(".gridRow").count()<100
            query(page,"pid == 42 && seq >= 49990",10)
            query(page,'dns.name == "fixture.12345.test"',1)
            assert page.evaluate("selected.seq")==12345
            page.set_viewport_size(dict(width=900,height=600))
            page.wait_for_timeout(200)
            assert page.evaluate("""()=>['grid','inspector','nav','save','start'].every(id=>{
              const r=document.getElementById(id).getBoundingClientRect();
              return r.width>0 && r.height>0 && r.bottom<=innerHeight+1 && r.right<=innerWidth+1})""")
            choose(page,"overview")
            page.wait_for_selector("#chart .hit")
            assert page.evaluate("document.body.scrollWidth<=innerWidth")
            print("PASS 50000-record limit including header, explicit partial status, virtualized scroll, filters and 900x600, startup to last batch",elapsed,"s",flush=True)


def large_packet_session(exe):
    with tempfile.TemporaryDirectory(prefix="gui07-",dir=Path("target").resolve()) as folder:
        db=bulk_pairing(exe.with_name("sentineltrace.exe"),Path(folder))
        with desktop(exe,"--db",db) as (p,proc):
            ready(p,"timeline")
            choose(p,"history")
            p.wait_for_selector('tr[data-sid="1"] .hRestore')
            t=time.monotonic()
            p.click('tr[data-sid="1"] .hRestore')
            p.wait_for_function("()=>session.meta.archive_id===1 && finished() && session.hasLinks && !hist.pending",timeout=60000)
            assert p.evaluate("session.rows.length===49998 && session.rows.every(r=>r.link?.pid===3200 && r.link.peer_sid===2)")
            assert p.evaluate("session.linkOffset===49998 && session.matched===49998 && session.ambiguous===0")
            elapsed=round(time.monotonic()-t,2)
            assert p.is_enabled("#start") and p.is_enabled("#open")
            query(p,"pairing == matched && pid == 3200 && udp",1282*6)
            assert p.evaluate("shown[shown.length-1].link.peer_seq===11539")
            print("PASS full desktop packet readback, 49998 candidates in 50 pages, filter on last page, seconds",elapsed,flush=True)

if __name__=="__main__":
    assert __debug__
    run(sys.argv[1])
    large_packet_session(Path(sys.argv[1]).resolve())
