"""v0.7 GUI acceptance using isolated local Windows processes and no UAC.
Only the empty inspection page can be captured for a distributable preview.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

from desktop_driver import desktop, file_action
from desktop_ui import choose, ready, screenshot
from desktop_live import configure, start, finished
from desktop_history import wait, open_library, select, export
from reputation_windows import actor, prepare
from history import call


def width(p):
    assert p.evaluate("['reputation','repBody'].every(k=>$(k).scrollWidth<=$(k).clientWidth+1)")


def inspect(exe,root,output):
    db=root/"inspect.sqlite3"
    test=root/"example.txt"
    test.write_bytes(Path("Example-marker.txt").read_bytes())
    sha=hashlib.sha256(test.read_bytes()).hexdigest()
    rules=root/"test.yar"
    rules.write_bytes(Path("Example.yar").read_bytes())
    with desktop(exe,"--db",db) as (p,proc):
        ready(p,"timeline")
        choose(p,"reputation")
        assert p.is_visible(".repIntro") and not db.exists()
        width(p)
        screenshot(p,output,"Reputation")
        p.click('#manageYara')
        file_action(p,proc,"#modal .primary",rules,save=False)
        wait(p)
        assert p.evaluate("rep.rules.rules.count")==1
        p.fill("#expectedHash",sha.upper())
        file_action(p,proc,"#inspectFile",test,save=False)
        p.wait_for_selector(".repIdentity")
        assert p.evaluate("rep.result.assessment.hash_match")
        assert p.locator(".repHit").count()==2 and sha in p.inner_text(".repHash")
        assert "Example_Local_Tag" in p.inner_text("#repBody")
        width(p)
        p.set_viewport_size(dict(width=950,height=660))
        width(p)
        p.click('#manageYara')
        p.get_by_role("button",name="移除自訂規則").click()
        wait(p)
        assert p.evaluate("rep.rules===null")
        p.fill("#expectedHash","")
        p.click("#inspectPid")
        p.fill("#repTarget",str(os.getpid()))
        p.click(f'.repCandidates [data-pid="{os.getpid()}"]')
        p.wait_for_function("()=>!hist.pending && !!rep.result?.assessment.process",timeout=15000)
        a=p.evaluate("rep.result.assessment")
        assert a["process"]["pid"]==os.getpid() and a["signature"]["state"]=="trusted"
        assert a["signature"]["method"]=="embedded" and len(a["yara"]["sets"])==1
        assert a["signature"]["subject"] in p.inner_text("#repBody")
        width(p)
        p.click("[data-rep=current]")
        assert "沒有程序信譽" in p.inner_text("#repBody")
        p.click("[data-rep=profiles]")
        wait(p)
        assert "沒有符合" in p.inner_text("#repBody")
        assert not db.exists()
        print("GUI file, SHA-256, YARA import/removal, signed PID, empty archive, widths: OK",flush=True)


def sample(exe,root,db,persist):
    child=actor(True)
    try:
        with desktop(exe,"--db",db) as (p,proc):
            configure(p,"basic",6,child.pid)
            assert p.is_checked("#inspectImage")
            p.set_checked("#persist",persist)
            start(p,"basic")
            p.wait_for_function("()=>session.rows.some(e=>e.event==='process_present')")
            child.stdin.write("go\n")
            child.stdin.flush()
            finished(p)
            assert child.communicate("end\n",timeout=6)[0].strip()=="done" and child.returncode==0
            result=p.evaluate("session.meta")
            assert not result["inspection_error"] and not result["archive_error"],(result["inspection_error"],result["archive_error"])
            assert result["profile"]["flags"]>=2 and result["profile"]["state"]=="ready"
            assert bool(result["archive_id"])==persist and p.is_visible("#profileBadge")
            choose(p,"processes")
            p.locator("#processes").get_by_role("button",name="程序信譽",exact=True).click()
            wait(p)
            assert p.locator(".repFinding").count()>=2
            choose(p,"alerts")
            p.click("#reviewAlert")
            wait(p)
            assert p.is_visible(".repIdentity")
            assert "127.0.0.2" in p.inner_text("#repBody") and "超過門檻" in p.inner_text("#repBody")
            assert p.locator(".repFinding").count()>=2
            width(p)
            p.set_viewport_size(dict(width=950,height=660))
            width(p)
            p.locator(".repFinding button").first.click()
            assert p.evaluate("page==='events'")
            cli=exe.with_name("sentineltrace.exe")
            if not persist:
                assert call(cli,db,"profiles")["total"]==3
                print("GUI memory-only comparison against saved baseline: OK",flush=True)
                return
            assert call(cli,db,"profiles")["total"]==4
            choose(p,"reputation")
            p.click("[data-rep=baselines]")
            wait(p)
            assert p.locator(".repRows button").count()==3
            p.click(".repRows [data-sid='1']")
            wait(p)
            assert p.inner_text("#baselineAction")=="撤回樣本"
            p.click("#baselineAction")
            p.click("#modal .primary")
            wait(p)
            assert call(cli,db,"baselines")["total"]==2
            assert p.evaluate("session.meta.profile.state")=="learning"
            assert p.inner_text("#baselineAction")=="加入基線"
            p.click("#baselineAction")
            p.click("#modal .primary")
            wait(p)
            assert call(cli,db,"baselines")["total"]==3
            assert p.evaluate("session.meta.profile.state")=="ready"
            p.click("[data-rep=profiles]")
            wait(p)
            digest=call(cli,db,"profile","4")["assessment"]["sha256"]
            p.fill("#hashQuery","0"*64)
            p.click("#repSearch")
            wait(p)
            assert p.locator(".repRows button").count()==0
            p.fill("#hashQuery",digest)
            p.press("#hashQuery","Enter")
            wait(p)
            assert p.locator(".repRows button").count()==4
            open_library(p,4)
            p.locator("tr[data-sid='4'] button").first.click()
            p.locator("#modal").get_by_role("button",name="程序信譽").click()
            wait(p)
            assert "127.0.0.2" in p.inner_text("#repBody")
            open_library(p,4)
            select(p,4)
            out=root/"report.json"
            export(p,proc,out)
            data=json.loads(out.read_bytes())
            assert len(data["profiles"])==1 and data["profiles"][0]["behavior"]["total"]>=2
            assert data["profiles"][0]["assessment"]["sha256"]==digest
            print("GUI live anomaly, evidence, baseline controls, search, history and report: OK",flush=True)
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=4)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("exe",type=Path)
    parser.add_argument("--screenshots",type=Path)
    parser.add_argument("--inspect-only",action="store_true")
    args=parser.parse_args()
    if args.screenshots:
        assert args.screenshots.resolve().parent==Path("target").resolve()
        args.screenshots.mkdir()
    with tempfile.TemporaryDirectory(dir=Path("target").resolve(),prefix="gui07-") as folder:
        root=Path(folder)
        exe=args.exe.resolve()
        inspect(exe,root,args.screenshots)
        if not args.inspect_only:
            db=root/"live.sqlite3"
            prepare(exe.with_name("sentineltrace.exe"),db)
            sample(exe,root,db,False)
            sample(exe,root,db,True)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
