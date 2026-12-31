"""Offline investigation report, using only the fixed bundled examples."""
import argparse
from pathlib import Path
import tempfile
from playwright.sync_api import sync_playwright
from history import call,fixture,EPOCH,encode

def check(exe,root,out):
    db=root/"ex.sqlite3"
    for src in ("--demo",fixture(),"Example.pcapng"):
        call(exe,db,"import",src,*([] if src=="--demo" else ["--host","offline-demo"]))
    doc=root/"report.html"
    args=["report","--sessions","1,2,3","--intel","Example-intel.json","--title","本機活動調查示例","--out",doc]
    call(exe,db,*args,"--notes","時間線已代換識別資料。配對示例使用獨立合成記錄，只供練習。")
    english=root/"en.html"
    call(exe,db,"report","--sessions","1,2,3","--language","en","--title","來源及完整性","--notes","告警及覆核","--out",english)
    text=english.read_text("utf8")
    assert '<html lang="en">' in text and "Sources and integrity" in text and "<h1>來源及完整性</h1>" in text and "告警及覆核" in text
    assert "Child reads a new parent script and connects" in text
    call(exe,db,"report","--sessions","1","--language","unsupported","--out",root/"invalid.html",fail=True)
    bad=root/"text.html"
    call(exe,db,"report","--sessions","1,2,3","--title","<script>alert(1)</script>","--out",bad,
         "--notes",'<img src="https://example.invalid/test"> & "plain"')
    partial=root/"partial.ndjson"
    rows=[
        dict(event="basic_start",pid=42,birth="seq:1",event_unix_us=EPOCH,network_etw=True,interval_ms=400),
        dict(event="etw_dns_query",category="dns",pid=42,sequence=1,event_unix_us=EPOCH+1000,
             query="fixture.test",qtype=1,status=None),
        dict(event="basic_stats",events=1,samples=1,network_etw=dict(events_lost=0,buffers_lost=0,queue_dropped=7))
    ]
    partial.write_bytes(encode(rows))
    call(exe,db,"import",partial,"--host","offline-demo")
    snapshot=root/"partial.html"
    call(exe,db,"report","--sessions","4","--out",snapshot)
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel="chrome",headless=True)
        p=browser.new_page(offline=True,viewport={"width":1280,"height":900})
        reqs=[]
        p.on("request",lambda req:reqs.append(req.url))
        p.goto(doc.as_uri())
        assert p.locator("h1").inner_text()=="本機活動調查示例"
        assert p.locator(".counts strong").all_inner_texts()==["3","114","3","39"]
        assert p.locator("table").count()==5
        assert "本機調查快照" in p.inner_text("header")
        assert p.locator("nav a").count()==p.locator(".back").count()==8
        for anchor in p.locator("nav a").all():
            target=anchor.get_attribute("href")
            anchor.press("Enter")
            assert p.evaluate("document.activeElement.id")==target[1:]
            p.locator(target+" ~ .back").first.press("Enter")
            assert p.evaluate("document.activeElement.id")=="contents"

        p.evaluate("window.scrollTo(0,0)")
        assert "告警及情報證據" in p.locator("body").inner_text()
        coverage=p.locator("details").filter(has_text="Sigma 規則覆蓋")
        coverage.locator("summary").click()
        assert coverage.locator("li").count()==3
        assert "packet　39 項適用，命中 6 次，資料不足 15 次" in coverage.inner_text()
        coverage.locator("summary").click()
        text=p.locator("body").inner_text()
        assert "IOC 命中 51 次" in text and "Sigma 命中 8 次" in text and "S1 #62" in text
        assert p.locator(".dataTable").first.locator("tbody tr").count()==6
        assert "S2 #2" in text and "S3 #1" in text and "ST-007" in text and "sentinel.test" in text
        if out:
            assert not out.exists()
            p.screenshot(path=out)
        for w in (1440,1024,900,600,360):
            p.set_viewport_size({"width":w,"height":720})
            assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"),(w,p.evaluate("document.documentElement.scrollWidth"))
        p.set_viewport_size({"width":1280,"height":900})
        pdf=p.pdf(print_background=True,prefer_css_page_size=True)
        assert pdf.startswith(b"%PDF-") and len(pdf)>25000
        p.goto(english.as_uri())
        assert p.locator('html').get_attribute('lang')=='en'
        assert p.locator("h1").inner_text()=="來源及完整性"
        for width in (360,900,1440):
            p.set_viewport_size({"width":width,"height":820})
            assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        for anchor in p.locator("nav a").all():
            assert p.locator(anchor.get_attribute("href")).count()==1
        assert p.pdf(print_background=True,prefer_css_page_size=True).startswith(b"%PDF")
        p.set_viewport_size({"width":1280,"height":900})
        p.goto(bad.as_uri())
        assert p.locator("script,img,iframe,object,link").count()==0
        # The only links are internal chapter anchors emitted by the renderer.
        assert p.locator("a").evaluate_all("""links => links.length > 0 && links.every(a =>
            a.getAttribute('href').startsWith('#') && document.getElementById(a.hash.slice(1))
            && (a.closest('nav') || a.matches('.back')))""")
        assert p.locator("h1").inner_text()=="<script>alert(1)</script>"
        p.goto(snapshot.as_uri())
        assert "1 個工作階段覆蓋受限" in p.inner_text(".limit")
        assert "佇列遺失 7" in p.inner_text("article")
        assert p.locator(".counts strong").nth(2).inner_text()=="0"
        assert p.locator("nav a").count()==p.locator(".back").count()==6
        assert set(reqs)=={doc.as_uri(),bad.as_uri(),snapshot.as_uri(),english.as_uri()}
        browser.close()
    print("PASS report content, cross-session references, offline browser at 360..1440, PDF rendering, no external requests and inert markup")

if __name__=="__main__":
    assert __debug__
    parser=argparse.ArgumentParser()
    parser.add_argument("cli",type=Path)
    parser.add_argument("--preview",type=Path)
    a=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="report06-",dir=Path("target").resolve()) as folder:
        check(a.cli.resolve(),Path(folder),a.preview)
