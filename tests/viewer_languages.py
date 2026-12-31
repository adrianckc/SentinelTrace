"""Exercise the standalone viewer without external requests or live data."""
from pathlib import Path
import re
import sys
from playwright.sync_api import sync_playwright

doc = Path(sys.argv[1] if len(sys.argv)>1 else "Timeline.html").resolve().as_uri()
with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="chrome", headless=True)
    p = browser.new_page(offline=True, locale="zh-HK")
    errors, requests = [], []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on("request", lambda r: requests.append(r.url))
    p.set_default_timeout(3500)
    p.goto(doc)
    assert not errors, errors
    assert p.input_value("#language") == "zh-HK"
    p.locator(".choice").last.click()
    raw = p.evaluate("JSON.stringify(selected)")
    p.click("#review summary")
    p.fill("#reason","測試 review")
    p.select_option("#language","en")
    assert p.input_value("#reason") == "測試 review"
    p.click("#review summary")
    for width in (1280,390,360):
        p.set_viewport_size(dict(width=width,height=820))
        assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        p.evaluate("scrollTo(0,0)")
        p.screenshot(path=f"target/offline-{width}.png")
        stray = [s for s in p.inner_text("body").splitlines() if re.search("[一-鿿]",s) and s.strip() != "繁中"]
        assert not stray, stray
    p.click("#jump")
    for lang in ("zh-HK","en"):
        p.select_option("#language",lang)
        assert p.locator("#events tr").count()==6
        assert p.evaluate("JSON.stringify(selected)") == raw
        assert ("ST-007" in p.inner_text("#scope"))
    p.click("#back")
    p.locator("#file").set_input_files(dict(name="bad.jsonl",mimeType="text/plain",buffer=b"invalid"))
    p.wait_for_selector("#error")
    assert "Invalid JSONL" in p.inner_text("#error")
    p.select_option('#language','zh-HK')
    assert 'JSONL 格式錯誤' in p.inner_text('#error')
    assert not errors and requests == [doc], (errors,requests)
    print("PASS offline viewer, both languages, alert detail, form, event scope, invalid file, mobile bounds")
    browser.close()
