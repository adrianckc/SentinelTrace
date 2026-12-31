"""Local Chromium test using an isolated temporary profile."""
from pathlib import Path
import sys
import json
from playwright.sync_api import sync_playwright

data=Path(sys.argv[1])
rows=[json.loads(line) for line in data.read_text(encoding="utf-8").splitlines() if line.strip()]
child=json.loads(data.with_name("child.json").read_text())["pid"]
assert rows[-1]["event"]=="timeline_stats"
total=rows[-1]["events"]
registry=sum(e.get("category")=="registry" for e in rows)
assert total==len(rows)-2 and total>100 and registry>8
with sync_playwright() as pw:
    browser=pw.chromium.launch(channel="chrome",headless=True)
    page=browser.new_page(locale="zh-HK",viewport={"width":1280,"height":820},offline=True)
    errors=[]
    page.on("pageerror",lambda e: errors.append(str(e)))
    page.goto(Path("Timeline.html").resolve().as_uri())
    page.set_default_timeout(3000)
    assert not errors, errors
    assert page.locator("#queue .choice").count()==3
    page.locator("#eventTab").click()
    assert page.locator("#events tr").count()==64
    page.screenshot(path="target/viewer-demo.png")
    page.locator("#tree button").last.click()
    assert page.locator("#events tr").count()==16
    page.locator("#events tr").first.click()
    assert "process_start" in page.locator("pre").inner_text()
    page.locator("#file").set_input_files(sys.argv[1])
    page.get_by_text("timeline.jsonl",exact=True).wait_for()
    assert page.locator("#count").inner_text()==f"{total} / {total} 項事件"
    page.locator("#next").click()
    assert page.locator("#page").inner_text()==f"2 / {(total+99)//100}"
    page.locator("#categories button").last.click()
    assert page.locator("#count").inner_text().startswith(f"{registry} /")
    page.locator("#search").fill("TestLabel")
    assert page.locator("#events tr").count()==8
    page.locator("#tree button").filter(has_text=f"PID {child} ").click()
    assert page.locator("#events tr").count()==4
    page.locator("#file").set_input_files({"name":"bad.jsonl","mimeType":"text/plain","buffer":b"invalid"})
    page.locator("#error").wait_for()
    assert page.locator("#events tr").count()==4
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not errors, errors
    print("PASS preview, file load,",total,"events, pagination, filtering, detail, malformed input and mobile bounds")
    browser.close()
