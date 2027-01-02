"""Only bundled examples. Isolated local WebView2, temporary SQLite, no UAC.
Previews must never use a user-supplied archive or a machine capture."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile

from desktop_driver import desktop, file_action
from desktop_ui import choose, query, ready, screenshot
from history import call, fixture

def wait(p,tab=None,total=None):
    p.wait_for_function("""([tab,n])=>hist.pending===null && (tab==null||hist.tab===tab) &&
        (n==null||hist.result?.total===n)""",arg=[tab,total],timeout=14000)

def open_library(p, n=None):
    choose(p,"history")
    wait(p)
    if p.evaluate("hist.tab")!="sessions":
        p.click('[data-tab="sessions"]')
    wait(p,"sessions",n)

def archive(p, n, host=None):
    open_library(p,n-1)
    p.click("#archive")
    if host:
        p.fill("#hostLabel",host)
    p.click("#confirmArchive")
    wait(p,"sessions",n)
    assert p.evaluate("session.saved && session.meta.archive_id") == n
    assert p.is_disabled("#archive")

def select(p,*ids):
    for sid in ids:
        p.check(f'#historyTable input[value="{sid}"]')
    assert sorted(p.evaluate("[...hist.chosen]"))==sorted(ids)
    assert p.is_enabled("#report")

def export(p,proc,dest,title="離線核對",notes="預覽 & 一般文字"):
    p.click("#report")
    p.fill("#reportTitle",title)
    p.fill("#reportNotes",notes)
    p.select_option("#reportFormat",dest.suffix[1:])
    file_action(p,proc,"#saveReport",dest)
    p.wait_for_function("()=>!hist.pending && $('modal').open && $('modalTitle').textContent==='調查報告已儲存'",timeout=14000)
    assert hashlib.sha256(dest.read_bytes()).hexdigest() in p.inner_text("#modalContent")
    p.get_by_role("button",name="完成",exact=True).click()
    assert notes in dest.read_text("utf-8") or dest.suffix==".html"

def ready_zh(p,kind):
    ready(p,kind)
    if p.input_value("#language") != "zh-HK":
        p.select_option("#language","zh-HK")
        p.wait_for_selector('html[lang="zh-HK"]')
        ready(p,kind)


def create(exe,root,db):
    with desktop(exe,"--db",db) as (p,proc):
        ready_zh(p,"timeline")
        assert not db.exists()
        open_library(p,0)
        assert not db.exists() and p.is_disabled("#report")
        archive(p,1)
        assert db.exists()
        p.click("#verifyDb")
        p.wait_for_selector(".auditOk")
        p.get_by_role("button",name="完成",exact=True).click()
        p.click("#start")
        p.wait_for_function("()=>sources.length>0")
        p.click("[data-mode=packet]")
        p.check("#pairProcess")
        assert p.is_visible("#target") and not p.is_checked("#persist")
        p.click("#capture [data-close]")
        assert not p.is_visible("#capture")
    for index,src in enumerate((fixture(),Path("Example.pcapng")),2):
        with desktop(exe,"--db",db,"--open",src.resolve()) as (p,proc):
            ready_zh(p,"timeline" if index==2 else "packet")
            if index==2:
                open_library(p,1)
                # Hold an independent writer lock on this disposable test
                # database. Changing tabs must not strand disabled controls.
                with closing(sqlite3.connect(db)) as con:
                    con.execute("begin immediate")
                    p.click("#archive")
                    p.fill("#hostLabel","offline-demo")
                    p.click("#confirmArchive")
                    p.wait_for_function("()=>hist.pending==='archive'")
                    choose(p,"overview")
                    assert p.is_disabled("#start") and p.is_disabled("#open")
                    wait(p)
                    assert p.is_enabled("#start") and p.is_enabled("#open") and p.is_enabled("#sample")
                    assert p.evaluate("!session.meta.archive_id && session.rows.length===11")
                    assert p.is_visible("#toast")
                    assert con.execute("select count(*) from sessions").fetchone()==(1,)
                    con.rollback()
            archive(p,index,"offline-demo")
            if index==3:
                p.wait_for_function("()=>session.hasLinks")
                assert p.evaluate("session.matched===39 && !session.ambiguous")
    print("PASS explicit opt-in, writer lock, tab change, retry, three separate windows, integrity and on-save pairing",flush=True)

def reopen(exe,root,db,out):
    with desktop(exe,"--db",db) as (p,proc):
        ready_zh(p,"timeline")
        open_library(p,3)
        assert p.locator("#historyMetrics strong").all_text_contents()==["3","114","3","39"]
        assert p.locator("#historyTable tbody tr").count()==3
        select(p,1,2,3)
        screenshot(p,out,"History")
        p.click("[data-tab=related]")
        wait(p,"related")
        assert p.locator('tr[data-kind=dns]').count()==1
        p.locator("tr[data-kind=dns] .hRestore").click()
        wait(p,"search",13)
        assert "sentinel.test" in p.inner_text("#historyScope")
        p.click("#hClear")
        wait(p,"search",117)
        assert p.locator("#historyTable tbody tr").count()==75
        p.click("#historyNext")
        wait(p,"search",117)
        assert p.locator("#historyTable tbody tr").count()==42
        # A failed second-page read must not leave a dangling result table
        # or a previous-page control referring to missing data.
        with closing(sqlite3.connect(db)) as con:
            con.execute("begin exclusive")
            p.click("#historyPrev")
            p.wait_for_function("()=>!hist.pending && $('historyRange').textContent==='查詢失敗'",timeout=11000)
            assert p.is_disabled("#historyPrev") and p.is_disabled("#historyNext")
            p.click("#clearSelection")
            assert not p.evaluate("hist.chosen.size")
            con.rollback()
        p.click("#hClear")
        wait(p,"search",117)
        open_library(p,3)
        select(p,1,2,3)
        p.click('[data-tab="search"]')
        wait(p,"search",117)
        p.click("#historyNext")
        wait(p,"search",117)
        p.click("#historyPrev")
        wait(p)
        p.fill("#hPid","3200")
        p.fill("#hPort","53")
        p.click("#hMore")
        p.select_option("#hPair","matched")
        p.select_option("#hProto","UDP")
        p.fill("#hFrom","2026-12-29T10:00")
        p.fill("#hUntil","2026-12-29T10:00")
        p.click("#hGo")
        wait(p,"search",6)
        assert p.locator("#historyTable tbody tr").count()==6
        screenshot(p,out,"Search")
        p.locator("#historyTable .hLabel").first.click()
        assert "sample-client.exe" in p.inner_text("#modalContent")
        p.get_by_role("button",name="定位記錄").click()
        p.wait_for_function("()=>session.meta.archive_id===3 && session.hasLinks && !hist.pending && page==='packets'")
        assert p.evaluate("session.rows.every(r=>r.pid===3200 && r.link.peer_sid===2)")
        query(p,"pairing == matched && pid == 3200 && process == sample-client.exe",39)
        p.wait_for_selector(".hexRow")
        assert "3200" in p.inner_text(".pairLine")
        screenshot(p,out,"Pairing")
        p.click(".pairLine")
        p.get_by_role("button",name="查看來源事件").click()
        p.wait_for_function("()=>session.meta.archive_id===2 && finished() && page==='events' && selected?.event.startsWith('etw_udp')")
        assert p.evaluate("selected.pid===3200")
        open_library(p,3)
        p.click(".histMetric.alert")
        wait(p,"search",3)
        p.fill("#hq","ST-007")
        p.click("#hGo")
        wait(p,"search",1)
        p.click("#historyTable .hRestore")
        p.wait_for_function("()=>page==='alerts' && $('alertDetail').textContent.includes('ST-007')")
        p.click("#allEvidence")
        assert p.evaluate("shown.length")==6
        open_library(p,3)
        for ext in ("json","html"):
            export(p,proc,root/("case."+ext))
        js=json.loads((root/"case.json").read_bytes())
        assert js["alerts"]==3 and js["packets"]==39 and js["events"]==114 and js["notes"]=="預覽 & 一般文字"
        assert all(l["peer_pid"]==3200 for l in js["pairings"])
        p.click("#clearSelection")
        assert p.is_disabled("#report")
        if out:
            # Only the fixed examples above. Explicit host label and allowlist.
            assert [s["origin"] for s in js["sessions"]]==["sample","import","import"]
            assert [s["scope"] for s in js["sessions"]]==["sample","import:offline-demo","import:offline-demo"]
        p.set_viewport_size({"width":900,"height":600})
        p.click('[data-tab="search"]')
        wait(p,"search")
        if not p.is_visible("#hFrom"):
            p.click("#hMore")
        p.wait_for_timeout(200)
        screenshot(p,out,"Narrow")
        assert p.evaluate("""()=>document.documentElement.scrollWidth===900 && $('history').scrollWidth<=$('history').clientWidth+1 &&
           $('historyTable').clientHeight>=145 && $('historyFoot').getBoundingClientRect().bottom<=innerHeight &&
           $('historyTable').scrollWidth<=$('historyTable').clientWidth+1""")
        p.click("#hClear")
        wait(p,"search",117)
        assert p.locator("#historyTable tbody tr").first.is_visible()
    print("PASS cold reopen, pivots, pagination, HKT search, packet-to-event and alert jumps, HTML/JSON, narrow window",flush=True)

def main():
    a=argparse.ArgumentParser()
    a.add_argument("desktop",type=Path)
    a.add_argument("--screenshots",type=Path)
    args=a.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True,exist_ok=False)
    exe=args.desktop.resolve()
    cli=exe.with_name("sentineltrace.exe")
    with tempfile.TemporaryDirectory(dir=Path("target").resolve(),prefix="gui07-") as folder:
        root=Path(folder)
        db=root/"本機 history.sqlite3"
        create(exe,root,db)
        before=hashlib.sha256(db.read_bytes()).digest()
        reopen(exe,root,db,args.screenshots)
        assert before==hashlib.sha256(db.read_bytes()).digest()
        assert call(cli,db,"verify")["sessions_verified"]==3
        with closing(sqlite3.connect(db)) as con:
            assert con.execute("select count(*) from pairings where state='matched'").fetchone()[0]==39
    print("PASS WebView2 and database closed, read-only actions unchanged",flush=True)

if __name__=="__main__":
    main()
