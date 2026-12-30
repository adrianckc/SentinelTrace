"""Offline browser integration using an isolated, temporary Chrome profile."""
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from playwright.sync_api import sync_playwright
import replay


def verify(page, executable, viewer, live, temp):
    errors, requests = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda req: requests.append(req.url.split(":")[0]))
    page.set_default_timeout(5000)
    page.goto(viewer.resolve().as_uri())
    find = page.locator
    click = page.click
    assert not errors, errors
    demo = replay.read(replay.run(executable, "--analyze", viewer.with_name("Example.ndjson"), "--json"))
    embedded = json.loads(find("#example").text_content())
    assert embedded == demo and len(replay.check_evidence(embedded)) == 3
    assert find("#nEvents").inner_text() == "64"
    assert find(".choice .score").all_inner_texts() == ["80\n高", "55\n中", "35\n低"]
    assert "MITRE ATT&CK T1486" in find("#inspector").inner_text()
    assert find("#inspector a").get_attribute("href") == "https://attack.mitre.org/techniques/T1486/"
    page.screenshot(path="target/viewer-v04.png", animations="disabled")
    click(".factor:first-of-type")
    assert find("#events tr").count() == 16
    click("#back")
    click("#jump")
    assert find("#events tr").count() == 32
    assert find("#events tr").first.locator("td").first.inner_text() == "#16"
    click("#clearEvidence")
    assert find("#events tr").count() == 64
    click("#alertTab")
    find("#tree button").last.click()
    assert find(".choice").count() == 1 and "ST-007" in find(".choice").inner_text()
    assert find(".factor").count() == 5
    page.screenshot(path="target/viewer-handoff.png", animations="disabled")
    click("#jump")
    assert find("#events tr").count() == 6
    assert find("#events tr td:nth-child(5)").all_inner_texts() == [
        "file_write", "process_start", "file_read", "registry_set_value", "etw_dns_query", "etw_tcp_connect"]
    find("#events tr").last.press("Enter")
    assert '"remote": "127.0.0.1:51002"' in find("#events pre").inner_text()
    click("#back")
    assert find(".choice").count() == 1
    click("#sample")
    for width in (1440, 1024, 860, 768, 390, 320):
        page.set_viewport_size(dict(width=width, height=844))
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), width
    page.set_viewport_size(dict(width=390, height=844))
    page.screenshot(path="target/viewer-v04-mobile.png", full_page=True, animations="disabled")
    click("#review summary")
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    click("#jump")
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    page.set_viewport_size(dict(width=1360, height=880))

    def provide(obj, name):
        find("#file").set_input_files({"name":name,"mimeType":"text/plain","buffer":replay.lines(obj).encode()})
        page.get_by_text(name, exact=True).wait_for()

    def refuse(obj, name):
        find("#file").set_input_files({"name":name,"mimeType":"text/plain","buffer":replay.lines(obj).encode()})
        find("#error").wait_for()
        assert find("#source").inner_text() != name

    find("#file").set_input_files(live)
    page.get_by_text(live.name, exact=True).wait_for()
    rows = replay.read(live.read_bytes())
    stats = rows[-2]
    assert find("#nEvents").inner_text() == str(rows[-1]["events"])
    assert str(stats["unresolved_skipped"]) in find("#quality").inner_text()
    if stats["suppressed"]:
        assert stats["suppressed"] == 1 and "2 待覆核" in find("#totals").inner_text()
        find("#status").select_option("suppressed")
        assert "live-control-04" in find("#inspector .notice").inner_text()
        rows = replay.read(replay.run(executable, "--analyze", live, "--json"))
        provide(rows, "no-policy.jsonl")
    assert "3 待覆核" in find("#totals").inner_text()
    find("#find").fill("t1059")
    assert find(".choice").count() == 1
    click("#jump")
    assert find("#events tr").count() == 6
    expected = next(a for a in rows if a.get("rule_id") == "ST-007")
    assert find("#events tr td:first-child").all_inner_texts() == ["#"+str(n) for n in expected["evidence_sequences"]]
    click("#back")
    find("#find").fill("ST-003")
    assert find(".choice").count() == 2
    find(".choice").last.click()
    click("#review summary")
    find("#reason").fill("   ")
    click("#download")
    assert "512 UTF-8" in find("#reviewInfo").inner_text()
    find("#reason").fill("核對過嘅測試")
    find("#days").select_option("1")
    now = int(time.time())
    with page.expect_download() as completed:
        click("#download")
    policy = temp / "review.json"
    completed.value.save_as(policy)
    entry = json.loads(policy.read_bytes())["entries"][0]
    assert entry["max_score"] == 55 and entry["rule_id"] == "ST-003"
    assert entry["reason"] == "核對過嘅測試"
    assert now+86400 <= entry["expires_unix_s"] <= int(time.time())+86400
    reviewed = replay.read(replay.run(executable, "--analyze", live, "--exceptions", policy, "--json"))
    assert reviewed[-2]["active"] == 2 and reviewed[-2]["suppressed"] == 1
    provide(reviewed, "reviewed.jsonl")
    find("#status").select_option("suppressed")
    assert find(".choice").count() == 1
    assert entry["reason"] in find("#inspector .notice").inner_text()
    assert find("#review").count() == 0
    click("#jump")
    assert find("#events tr").count() == 16
    click("#back")
    find("#status").select_option("active")
    assert find(".choice").count() == 2 and "80" in find(".choice").first.inner_text()

    hostile = deepcopy(demo)
    alarm = next(a for a in hostile if a.get("score") == 80)
    alarm["reference"] = "javascript:alert(0)"
    alarm["title"] = '<img src="https://invalid.example" onerror="alert(1)">'
    provide(hostile, "untrusted.ndjson")
    assert find("#inspector h2").inner_text() == alarm["title"] and find("img").count() == 0
    assert find("#inspector a").get_attribute("href") == "https://attack.mitre.org/techniques/T1486/"
    provide(demo[:-2], "partial.ndjson")
    assert find("#quality").is_visible()
    click("#review summary")
    assert find("#download").is_disabled()
    alarm["evidence_sequences"] = [999999]
    refuse(hostile, "missing-evidence.ndjson")
    provide(demo, "restored.ndjson")
    bad = deepcopy(demo)
    bad[-2]["active"] = 0
    refuse(bad, "bad-stats.ndjson")
    provide(demo, "restored-2.ndjson")
    bad = deepcopy(demo)
    bad[-2]["coverage_limited"] = True
    refuse(bad, "bad-coverage.ndjson")
    provide(demo, "restored-3.ndjson")
    bad = deepcopy(demo)
    bad[2]["path"] = {"toString": 1}
    refuse(bad, "bad-field.ndjson")
    synth = temp / "synthetic.ndjson"
    synth.write_text(replay.lines(replay.sample()), encoding="utf-8")
    all_rules = replay.read(replay.run(executable, "--analyze", synth, "--json"))
    provide(all_rules, "all-rules.ndjson")
    assert find(".choice").count() == 8
    for code in sorted({a["rule_id"] for a in replay.check_evidence(all_rules)}):
        find("#find").fill(code)
        assert code in find("#inspector .meta").inner_text()
        click("#jump")
        assert find("#events tr").count() >= 2
        click("#back")
    legacy = [r for r in demo if r["event"] not in ("alert", "detection_stats")]
    provide(legacy, "raw.ndjson")
    assert "未有偵測報告" in find("#health").inner_text() and find("#timeline").is_visible()
    click("#alertTab")
    assert "--analyze" in find("#inspector pre").inner_text()
    assert not errors, errors
    assert all(scheme in ("file", "blob") for scheme in requests), requests
    print("PASS demo matches CLI, live alerts, factor and five-category evidence, scope, filters, "
          "exception download and replay, display safety, missing evidence, malformed stats, "
          "partial trace, 320-1440px and zero external requests")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    live, exe, viewer = map(Path, sys.argv[1:])
    with TemporaryDirectory(dir="target") as directory, sync_playwright() as pw:
        chrome = pw.chromium.launch(channel="chrome", headless=True)
        page = chrome.new_page(viewport=dict(width=1360, height=864), offline=True,
                               accept_downloads=True, reduced_motion="reduce")
        verify(page, exe, viewer, live, Path(directory))
        chrome.close()
