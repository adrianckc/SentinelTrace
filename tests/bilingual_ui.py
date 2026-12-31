"""Offline language, demo navigation and evidence integrity regression."""
from pathlib import Path
import sys
from desktop_driver import desktop
from desktop_ui import ready, choose

root = Path(sys.argv[1]).resolve()
dest = Path(sys.argv[2]).resolve()
assert Path("target").resolve() in root.parents and (root / "SentinelTrace.portable").is_file()
dest.mkdir(exist_ok=True, parents=True)
errors = []


def language(tag):
    if p.locator("html").get_attribute("lang") != tag:
        p.select_option("#language", tag)
        p.wait_for_selector(f'html[lang="{tag}"]')
        ready(p, "timeline")
    assert p.input_value("#language") == tag


def check_ui():
    assert p.evaluate("document.body.scrollWidth<=innerWidth")
    if p.input_value("#language") == "en":
        stray = p.evaluate(r"""() => {
            let values = document.body.innerText.split('\n');
            for (const e of document.querySelectorAll('[title],[placeholder],[aria-label],[aria-description]')) {
                if (e.offsetWidth && e.id !== 'language')
                    values.push(e.title,e.placeholder,e.ariaLabel,e.ariaDescription);
            }
            return values.filter(v=>v && /[一-鿿]/.test(v) && v.trim()!=='繁中');
        }""")
        assert not stray, (p.inner_text("#heading"), stray[:5])


def shot(name):
    p.mouse.move(1, 1)
    p.wait_for_timeout(175)
    p.screenshot(path=dest / f"{name}.png", animations="disabled")
    check_ui()


with desktop(root / "sentineltrace-desktop.exe", portable_profile=True) as (p, proc):
    p.on("pageerror", lambda e: errors.append(str(e)))
    ready(p, "timeline")
    if p.evaluate("document.documentElement.classList.contains('dark')"):
        p.click("#theme")
    raw = p.evaluate("session.rows.map(r=>r.raw)")
    for tag in ["zh-HK", "en"]:
        language(tag)
        for width, height in [(1376, 878), (917, 585)]:
            p.set_viewport_size(dict(width=width, height=height))
            choose(p, "overview")
            shot(f"{tag}-{width}")
            p.click("#help")
            p.wait_for_selector("dialog[open]")
            check_ui()
            p.keyboard.press("Escape")
            for page in ["processes","events","packets","rules","history","integrations","reputation","intelligence","alerts"]:
                choose(p, page)
                p.wait_for_timeout(90)
                check_ui()
            if width == 1376:
                p.locator('#queue [data-rule=ST-003]').first.click()
                shot(f"{tag}-queue")
            p.click("#queue [data-rule=ST-007]")
            shot(f"{tag}-alert-{width}")
            p.click("#allEvidence")
            assert p.evaluate("shown.map(x=>x.seq)") == [48,49,50,58,62,63]
            for seq, pid in [(48,1000),(50,1001),(63,1001)]:
                p.locator(f'[data-seq="{seq}"]').first.click()
                assert p.evaluate("[selected.seq,selected.pid]") == [seq,pid]
                shot(f"{tag}-event{seq}-{width}")
            if width == 1376:
                for lang in ["en" if tag=="zh-HK" else "zh-HK", tag]:
                    language(lang)
                    assert p.evaluate("[page,selected?.seq,shown.length]") == ["events",63,6]
                    assert p.evaluate("session.rows.map(r=>r.raw)") == raw
                    check_ui()
            p.click("#backFromLens")
            assert p.evaluate("session.alerts.find(a=>a.idx===alertIndex).rule_id") == "ST-007"
            print(tag,width,"PASS",flush=True)
    assert not errors, errors
print("PASS bilingual UI, demo evidence, return navigation and raw record integrity")
