"""Run against a freshly extracted demo under target, never a personal profile."""
from pathlib import Path
from desktop_driver import desktop
from desktop_ui import ready,choose
import sys,time,re
root=Path(sys.argv[1]).resolve()
dest=Path(sys.argv[2]).resolve()
assert Path("target").resolve() in root.parents and (root/"SentinelTrace.portable").exists()
assert not (root/"Data").exists()
dest.mkdir(parents=True,exist_ok=True)
exe=root/'sentineltrace-desktop.exe'
def snap(name):
    p.wait_for_timeout(300)
    p.screenshot(path=str(dest/(name+".png")),scale='css')
def language(tag):
    if p.locator("html").get_attribute("lang")!=tag:
        p.select_option("#language",tag)
        p.wait_for_selector(f'html[lang="{tag}"]')
        ready(p,"timeline")
for n in range(3):
    t=time.perf_counter()
    with desktop(exe,portable_profile=True) as (p,proc):
        print(p.evaluate('document.body.innerText.slice(0,100)'),flush=True)
        errors=[]
        p.on('pageerror',lambda e:errors.append(str(e)))
        ready(p,'timeline')
        print("ready",time.perf_counter()-t,flush=True)
        p.set_viewport_size(dict(width=1376,height=878))
        if n==0:
            assert p.evaluate("systemLanguage('fr-FR')==='en' && systemLanguage('zh-HK')==='zh-HK'")
            language('zh-HK')
            snap("hk")
            language('en')
            for name in ['overview','processes','events','history','integrations','rules','alerts']:
                choose(p,name)
                if name=='alerts':p.click('#queue [data-rule=ST-007]')
                if name=='processes':
                    p.locator(".processRow").last.click()
                snap(name)
                body=p.locator('body').inner_text()
                print(name,[x[:90] for x in body.splitlines() if re.search('[一-鿿]',x)][:5],flush=True)
            p.locator('.seqBtn').first.click()
            assert p.evaluate("shown.map(x=>x.seq)")==[48,49,50,58,62,63]
            snap('raw')
            for seq in [50,58,62,63]:
                p.locator(f'[data-seq="{seq}"]').first.click()
                assert p.evaluate("selected.seq")==seq
                snap('event'+str(seq))
            p.click('#backFromLens')
            choose(p,'overview')
            p.focus('#theme')
            p.keyboard.press("Space")
            snap('dark')
            for width,height in [(1100,702),(917,585),(800,550)]:
                p.set_viewport_size(dict(width=width,height=height))
                for page in ['overview','alerts','events','history','integrations','processes']:
                    choose(p,page)
                    assert p.evaluate("document.body.scrollWidth<=innerWidth")
                    if page=='overview':snap('dark'+str(width))
        else:
            assert p.evaluate("document.documentElement.lang==='en' && document.documentElement.classList.contains('dark')")
        assert not errors,errors
with desktop(exe,'--open',root/'Example.pcapng',portable_profile=True) as (p,proc):
    ready(p,'packet')
    p.set_viewport_size(dict(width=1376,height=878))
    p.wait_for_selector('.hexRow')
    p.locator('.layer[data-key=ip] summary').click()
    p.wait_for_selector(".digits .lit")
    assert p.locator(".digits .lit").first.evaluate("el=>getComputedStyle(el).backgroundColor")!="rgba(0, 0, 0, 0)"
    snap("packets")
print("PASS")
