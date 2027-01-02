"""Windows WebView2 and native picker tests for local intelligence packs.
Only bundled teaching data can appear in distributable previews.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from desktop_driver import desktop, file_action
from desktop_ui import choose, ready, screenshot
from desktop_live import configure, start, finished
from desktop_history import open_library, select, wait
from history import call
from intelligence import PACK, RULE, actor, check, live_pack, verify_live


def done(p, total=None):
    p.wait_for_function("()=>!hist.pending && it.now?.done",timeout=12000)
    assert not p.evaluate("it.now.error")
    if total is not None:
        assert p.evaluate("it.now.total")==total, p.evaluate("it.now.stats")


def size(p):
    assert p.evaluate("""['intelligence','intelWorkspace','intelDetail','rail'].every(k=>
        $(k).scrollWidth<=$(k).clientWidth+1)&&document.body.scrollWidth<=innerWidth+1""")
    assert p.evaluate("$('rail').scrollHeight <= $('rail').clientHeight + 1")


def author(exe,root,output):
    cli=exe.with_name("sentineltrace.exe")
    saved=root/"情報測試.json"
    db=root/"no.sqlite3"
    with desktop(exe,"--db",db) as (p,proc):
        ready(p,"timeline")
        if p.input_value("#language") != "zh-HK":
            p.select_option("#language","zh-HK")
            p.wait_for_selector('html[lang="zh-HK"]')
            ready(p,"timeline")
        choose(p,"intelligence")
        assert p.is_visible("#intelExample") and not p.is_visible("#intelBadge")
        p.click("#intelExample")
        done(p,5)
        assert p.evaluate("session.alerts.length===3 && it.now.stats.events===64")
        assert p.locator("#intelList .item").count()==4
        assert p.is_visible(".itEv[data-seq='58']")
        p.mouse.move(2,2)
        if output:
            p.wait_for_selector("#toast",state="hidden")
        screenshot(p,output,"Intelligence")
        size(p)
        p.click(".itEv[data-seq='58']")
        assert p.evaluate("page==='events' && selected.seq===58 && selected.event==='registry_set_value'")
        choose(p,"alerts")
        p.click("#intelAlerts")
        p.fill("#intelQuery","LAB-FILE")
        assert p.locator(".itEv").count()==2
        p.select_option("#intelFilter","sigma")
        assert not p.locator(".itEv").count()
        p.select_option("#intelFilter","all")
        p.fill("#intelQuery","")
        p.click("[data-it=sigma]")
        p.click("#itEdit")
        sample=p.input_value("#sigmaYaml")
        assert "dns_query" in sample
        p.click("#sigmaTest")
        wait(p)
        assert "命中 1 次" in p.inner_text("#intelValidation")
        if output:
            p.mouse.move(2,2)
            screenshot(p,output,"Sigma")
        original=p.evaluate("it.pack.pack_sha256")
        p.fill("#sigmaYaml",sample.replace("QueryName","CommandLine"))
        for button in ["#sigmaTest","#sigmaApply"]:
            p.click(button)
            wait(p)
            assert "CommandLine" in p.inner_text("#intelValidation")
            assert p.evaluate("it.pack.pack_sha256")==original
            assert p.is_visible("#sigmaYaml")
        p.fill("#sigmaYaml",sample.replace("localhost","example.invalid"))
        p.click("#sigmaApply")
        done(p,4)
        assert p.evaluate("it.dirty && it.tab==='sigma'")
        p.click("#intelAdd")
        initial=p.input_value("#sigmaYaml")
        p.fill("#sigmaYaml",initial.replace("QueryType","CommandLine"))
        p.click("#sigmaApply")
        wait(p)
        assert "CommandLine" in p.inner_text("#intelValidation") and p.evaluate("it.pack.rules.length")==3
        p.fill("#sigmaYaml",initial)
        p.select_option("#sigmaTemplates","network_connection")
        p.get_by_role("button",name="插入範本").click()
        p.click("#sigmaTest")
        wait(p)
        assert "命中 1 次" in p.inner_text("#intelValidation")
        p.click("#sigmaApply")
        done(p,5)
        assert p.evaluate("it.pack.rules.length")==4
        p.click("#itEnable")
        done(p,4)
        assert "已停用" in p.inner_text("#intelDetail")
        p.click("#itDrop")
        p.click("#itConfirmDrop")
        done(p,4)
        assert p.evaluate("it.pack.rules.length")==3
        p.click("[data-it=ioc]")
        p.click("#intelAdd")
        p.fill("#iocId","portal")
        p.fill("#iocValue","LOCALHOST.")
        p.click("#iocApply")
        wait(p)
        assert "重複" in p.inner_text("#intelValidation")
        p.select_option("#iocKind","ip")
        p.fill("#iocValue","127.0.0.1")
        p.fill("#iocSource","<b>local</b>")
        p.fill("#iocExpiry","2024-05-14T13:00")
        p.click("#iocApply")
        done(p,4)
        assert p.evaluate("it.selected==='portal' && it.pack.document.indicators[4].expires_unix_s===1715662800"), p.evaluate("[it.selected,it.pack.document.indicators[4],$('modal').open,$('intelValidation')?.textContent,$('iocExpiry')?.value,$('toast').textContent]")
        assert "已過期" in p.inner_text("#intelDetail") and "<b>local</b>" in p.inner_text("#intelDetail")
        assert p.locator("#intelDetail dd b").count()==0
        p.click("#itEdit")
        p.fill("#iocExpiry","")
        p.click("#iocApply")
        done(p,5)
        p.click("#itEnable")
        done(p,4)
        p.click("#itEnable")
        done(p,5)
        p.set_viewport_size(dict(width=915,height=620))
        size(p)
        p.click("[data-it=now]")
        size(p)
        p.set_viewport_size(dict(width=1376,height=860))
        file_action(p,proc,"#intelSave",saved)
        wait(p)
        fingerprint=p.evaluate("it.pack.pack_sha256")
        assert not p.evaluate("it.dirty")
        assert fingerprint==hashlib.sha256(saved.read_bytes()).hexdigest()
        assert check(cli,"--intel",saved)["pack_sha256"]==fingerprint
        result=root/"hits.json"
        file_action(p,proc,"#intelExport",result)
        wait(p)
        assert json.loads(result.read_bytes())["total"]==5
        p.click("#intelPack")
        p.click("#itClear")
        p.click("#itConfirmClear")
        wait(p)
        assert p.evaluate("it.pack===null && it.now===null")
        p.click("#intelImport")
        file_action(p,proc,"#intelReplace",saved,save=False)
        done(p,5)
        assert p.evaluate("it.pack.pack_sha256")==fingerprint
        p.click("#intelImport")
        file_action(p,proc,"#intelMerge",saved,save=False)
        wait(p)
        assert p.evaluate("it.pack.pack_sha256")==fingerprint and "重複" in p.inner_text("#toast")
        extra=root/"single.yml"
        extra.write_text(RULE.read_text("utf8").replace("a12d1783","e12d1783"),encoding="utf8")
        p.click("#intelImport")
        file_action(p,proc,"#intelMerge",extra,save=False)
        done(p,6)
        assert p.evaluate("it.pack.rules.length===4 && it.dirty")
        csv=root/"示例指標.csv"
        csv.write_bytes(Path("Example-ioc.csv").read_bytes())
        p.click("#intelImport")
        file_action(p,proc,"#intelMerge",csv,save=False)
        done(p,11)
        assert p.evaluate("it.now.groups.find(g=>g.id==='CSV-KEY').samples.map(x=>x.seq)")==[57,58,59,60,61]
        assert p.evaluate("it.pack.active_iocs===9 && it.pack.document.indicators.length===9")
        assert set(p.evaluate("it.pack.document.indicators.map(x=>x.id)"))=={
            "LAB-DNS","LAB-FILE","LAB-NET","LAB-HASH","portal","CSV-KEY","CSV-IMAGE","CSV-DNS","CSV-CLIENT"}
        marker=root/"example.txt"
        marker.write_bytes(Path("Example-marker.txt").read_bytes())
        choose(p,"reputation")
        file_action(p,proc,"#inspectFile",marker,save=False)
        wait(p)
        assert "LAB-HASH" in p.inner_text("#repBody")
        assert not db.exists()
    print("PASS WebView2 sample, evidence jumps, draft validation, IOC life cycle, save/import/merge, narrow layout, file hash",flush=True)


def archive(exe,root):
    cli=exe.with_name("sentineltrace.exe")
    db=root/"history.sqlite3"
    call(cli,db,"import","Example.ndjson")
    call(cli,db,"import","Example.pcapng")
    initial=hashlib.sha256(db.read_bytes()).hexdigest()
    with desktop(exe,"--db",db,"--intel",PACK.resolve(),"--open",Path("Example.pcapng").resolve()) as (p,proc):
        ready(p,"packet")
        done(p,45)
        choose(p,"intelligence")
        p.click(".itEv[data-seq='2']")
        assert p.evaluate("page==='packets' && selected.seq===2")
        open_library(p,2)
        select(p,1,2)
        p.click("#intelHistory")
        wait(p)
        assert p.evaluate("it.tab==='past'&&it.past.total===50&&it.now.total===45")
        p.click("[data-intel-id=LAB-DNS]")
        p.click(".itEv[data-seq='62']")
        p.wait_for_function("()=>session.meta.archive_id===1&&finished()&&page==='events'&&selected?.seq===62")
        done(p,5)
        assert p.evaluate("it.past.total===50")
        choose(p,"intelligence")
        p.click("[data-it=past]")
        dest=root/"past.json"
        file_action(p,proc,"#intelExport",dest)
        wait(p)
        result=json.loads(dest.read_bytes())
        assert result["total"]==50 and {s["sid"] for s in result["sessions"]}=={1,2}
        open_library(p,2)
        p.click("#report")
        assert not p.is_checked("#reportIntel")
        p.check("#reportIntel")
        p.select_option("#reportFormat","json")
        out=root/"report.json"
        file_action(p,proc,"#saveReport",out)
        wait(p)
        report=json.loads(out.read_bytes())
        assert report["intelligence"]["groups"]==result["groups"]
        assert report["alerts"]==3 and report["events"]==103
    assert hashlib.sha256(db.read_bytes()).hexdigest()==initial
    print("PASS desktop historical correlation (2 sessions), PCAPNG and DNS jumps, JSON exports, unchanged archive",flush=True)


def live(exe,root):
    db=root/"live.sqlite3"
    child=actor(True)
    try:
        with desktop(exe,"--db",db,"--intel",live_pack(root)) as (p,proc):
            configure(p,"basic",8,child.pid)
            p.check("#persist")
            start(p,"basic")
            p.wait_for_function("()=>session.rows.some(e=>e.event==='process_present')")
            choose(p,"intelligence")
            assert p.is_disabled("#intelAdd")
            child.stdin.write("go\n")
            child.stdin.flush()
            p.wait_for_function("""()=>session.meta.state==='running' && it.now?.stats?.sigma_hits>0 &&
                it.now.groups.some(g=>g.id==='LOCAL-UDP') && !it.now.done""",timeout=7500)
            at=p.evaluate("session.meta.elapsed")
            assert p.is_visible("#intelBadge") and p.is_visible("[data-intel-id=LOCAL-UDP]")
            finished(p)
            done(p)
            assert child.communicate("end\n",timeout=5)[0].strip()=="done" and child.returncode==0
            data=p.evaluate("it.now")
            counts=verify_live(data,child.pid)
            assert data["stats"]["events"]==p.evaluate("session.rows.length")
            p.click("[data-intel-id=LOCAL-UDP]")
            p.locator(".itEv").first.click()
            assert p.evaluate("selected.pid") == child.pid and p.evaluate("selected.raw.remote.startsWith('127.0.0.2:')")
            open_library(p,1)
            select(p,1)
            p.click("#intelHistory")
            wait(p)
            assert counts==verify_live(p.evaluate("it.past"),child.pid)
            p.click("[data-intel-id=OWN-HASH]")
            p.click("[data-seq=hash]")
            wait(p)
            assert p.is_visible(".repIdentity") and p.evaluate("page==='reputation'")
            open_library(p,1)
            p.click(".hRestore")
            p.wait_for_function("()=>session.meta.archive_id===1&&finished()&&page==='overview'")
            done(p)
            assert counts==verify_live(p.evaluate("it.now"),child.pid)
            print("PASS live GUI during capture at",at,"ms, saved and restored, stats",data["stats"],flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=6)


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("exe",type=Path)
    ap.add_argument("--preview",type=Path)
    ap.add_argument("--live",action="store_true")
    args=ap.parse_args()
    assert __debug__
    if args.preview:
        args.preview.mkdir(exist_ok=False,parents=True)
    with tempfile.TemporaryDirectory(prefix="gui09-",dir=Path("target").resolve()) as folder:
        directory=Path(folder)
        author(args.exe.resolve(),directory,args.preview)
        archive(args.exe.resolve(),directory)
        if args.live:
            live(args.exe.resolve(),directory)
