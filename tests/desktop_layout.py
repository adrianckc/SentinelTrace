"""Windows WebView2 layout regression. Only local demo rows and Example.pcapng."""
import argparse
import json
import tempfile
from pathlib import Path

from desktop_driver import desktop, file_action
from desktop_protection import folder, GUI, retry
from desktop_ui import ready, choose, query

WIDTHS = (1376, 1210, 1101, 1100, 1099, 1024, 900)


def resize(page, width, height):
    page.set_viewport_size(dict(width=width, height=height))
    page.evaluate("()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done(true))))")


def snapshot(page, out, name):
    if out:
        page.wait_for_timeout(180)
        assert "c:\\users\\" not in page.inner_text("body").lower()
        page.screenshot(path=out/(name+".png"), scale="css")


def grid(page, out, packet=False):
    report = []
    for w in WIDTHS:
        resize(page, w, 700)
        for right in (False, True):
            page.eval_on_selector("#grid", "(g,end)=>g.scrollLeft=end?g.scrollWidth:0", right)
            result = page.evaluate("""() => {
              const heads=[...document.querySelectorAll('#columns>*')];
              const rows=[...document.querySelectorAll('.gridRow')];
              const offsets=rows.flatMap(r=>[...r.children].map((c,i)=>
                  c.getBoundingClientRect().x-heads[i].getBoundingClientRect().x));
              const first=rows[0], group=first.querySelector('.group');
              return {labels:heads.map(h=>h.innerText.trim()),
                cells:[...first.children].map(c=>c.innerText.trim()),
                aligned:rows.every(r=>r.children.length===heads.length && [...r.children].every(c=>c.offsetWidth)),
                rows:rows.length, delta:Math.max(...offsets.map(Math.abs)),
                bg:getComputedStyle(first).backgroundColor, ink:getComputedStyle(group).color,
                padding:getComputedStyle(group).paddingTop, x:document.querySelector('#grid').scrollLeft};
            }""")
            if not right and w in (900, 1100, 1101, 1376):
                snapshot(page, out, ("pk-" if packet else "grid-")+str(w))
            if right and w==900 and not packet:
                snapshot(page, out, "pan900")
            assert result["rows"] >= 6 and result["aligned"] and result["delta"] <= 1, (w,result)
            assert result["padding"]=="0px" and result["ink"]=="rgb(13, 72, 68)", result
            if packet:
                assert result["labels"][5:7]==["協定","長度"]
                assert result["cells"][5:7]==["DNS / UDP","59"],result
            else:
                assert result["labels"][5:7]==["類別","操作"]
                assert result["cells"][5:]==["檔案","file_write",r"C:\Lab\handoff.py","4.0 KiB","35"],result
            report.append(dict(width=w,right=right,**result))
    return report


def verify(pkg, out):
    if out:
        out.mkdir(exist_ok=False,parents=True)
    work = tempfile.TemporaryDirectory(dir=Path("target").resolve(),prefix="layout-")
    report = {}
    try:
        root = Path(work.name)/"gui10-layout"
        folder(pkg,root)
        with desktop(root/GUI,"--db",root/"unused.sqlite3") as (p,proc):
            ready(p,"timeline")
            if p.input_value("#language") != "zh-HK":
                p.select_option("#language","zh-HK")
                p.wait_for_selector('html[lang="zh-HK"]')
                ready(p,"timeline")
            choose(p,"overview")
            assert p.inner_text("#state")=="實測示例" and p.evaluate("session.rows.length")==64
            for w,h,name in [(1376,878,"overview1376"),(1280,650,"D00"),(900,600,"D10")]:
                resize(p,w,h)
                snapshot(p,out,name)
                parts=p.evaluate("""()=>['#overview','#topAlerts','#topAlerts .alertRow:last-child',
                       '#legend','#donut','#chartCaption','.charts','footer'].map(sel=>{
                    const e=document.querySelector(sel),r=e.getBoundingClientRect();
                    return [sel,r.top,r.bottom,e.scrollHeight-e.clientHeight]})""")
                print(w,parts,flush=True)
                assert parts[2][2]<=min(parts[1][2],parts[-1][1])+1 and parts[0][3]<=1, parts
                assert max(r[2] for r in parts[3:6])<=parts[6][2]+1, parts
                # Exercise badge boundary states in memory only. Restore demo before drilling down.
                for count in (0,1,3):
                    p.evaluate("n=>{session.alertTotal=n;status()}",count)
                    b=p.locator("#nav").get_by_role("button",name="告警中心",exact=True)
                    assert b.count()==1 and b.get_attribute("aria-description")==f"{count} 項待覆核"
                    assert p.locator("#alertBadge").is_visible()==(count>0)
                report[name]=parts
            p.locator("#topAlerts .alertRow").last.click()
            assert p.locator("#queue .on").get_attribute("data-rule")=="ST-007"
            for width in (900,1376):
                resize(p,width,600 if width==900 else 878)
                choose(p,"overview")
                p.click("#allAlerts")
                p.click("#queue [data-rule=ST-007]")
                snapshot(p,out,"D11" if width==900 else "D03")
                p.locator(".seqBtn").first.click()
                assert p.evaluate("shown.map(r=>r.seq)")==[48,49,50,58,62,63]
                assert p.evaluate("selected.seq")==48
                snapshot(p,out,"D12" if width==900 else "D04")
                if width==1376:
                    report["events"]=grid(p,out)
                p.click("#backFromLens")
                assert p.locator("#queue .on").get_attribute("data-rule")=="ST-007"
            dest=root/"sample-007.json"
            file_action(p,proc,"#saveEvidence",dest)
            evidence=json.loads(dest.read_bytes())
            assert evidence["complete"] and evidence["alert"]["rule_id"]=="ST-007"
            assert evidence["alert"]["evidence_sequences"]==[r["sequence"] for r in evidence["records"]]==[48,49,50,58,62,63]
            assert evidence["summary"]["events"]==64 and evidence["detection"]["alerts"]==3
            choose(p,"events")
            query(p,"pid == 1001 && (dns || tcp)",2)
            p.fill("#query","pid === abc")
            assert p.is_visible("#queryError") and p.evaluate("shown.length")==2
            query(p,"pid == 99999999",0)
            query(p,"",64)
            p.focus("#grid")
            p.keyboard.press("End")
            p.keyboard.press("ArrowUp")
            assert p.evaluate("selected.seq")==63
        with desktop(root/GUI,"--open",Path("Example.pcapng").resolve()) as (p,proc):
            ready(p,"packet")
            if p.input_value("#language") != "zh-HK":
                p.select_option("#language","zh-HK")
                p.wait_for_selector('html[lang="zh-HK"]')
                ready(p,"packet")
            p.wait_for_selector(".hexRow")
            assert p.evaluate("session.rows.length===39 && session.rows.every(r=>['192.0.2.10','198.51.100.53'].includes(r.src.ip))")
            p.locator(".layer[data-key=ip] summary").click()
            assert p.locator(".digits .lit").count()==20
            report["packets"]=grid(p,out,True)
        if out:
            (out/"layout.json").write_text(json.dumps(report,ensure_ascii=False,indent=1),encoding="utf8")
    finally:
        retry(work.cleanup)
    print("PASS 28 grid comparisons, dashboard, navigation, evidence, filters, packet bytes")


if __name__=="__main__":
    assert __debug__
    parser=argparse.ArgumentParser()
    parser.add_argument("package",type=Path)
    parser.add_argument("--screenshots",type=Path)
    args=parser.parse_args()
    verify(args.package.resolve(),args.screenshots)
