"""Real WebView2 keyboard, AX and color-mode checks in a new demo profile."""
import sys,re,time
from pathlib import Path
from desktop_driver import desktop
from desktop_ui import ready,choose
root=Path(sys.argv[1]).resolve()
dest=Path(sys.argv[2]).resolve()
assert Path('target').resolve() in root.parents and (root/'SentinelTrace.portable').is_file()
dest.mkdir(parents=True,exist_ok=True)
with desktop(root/'sentineltrace-desktop.exe',portable_profile=True) as (p,proc):
    ready(p,'timeline')
    p.set_viewport_size(dict(width=1100,height=702))
    c=p.context.new_cdp_session(p)
    c.send('Accessibility.enable')
    for tag in ['zh-HK','en']:
        if p.locator('html').get_attribute('lang')!=tag:
            p.select_option('#language',tag)
            p.wait_for_selector(f'html[lang="{tag}"]')
            ready(p,'timeline')
        assert p.evaluate("T('YAML 語法錯誤，行 4，欄 6。')").startswith('Invalid YAML' if tag=='en' else 'YAML')
        p.focus('.skipNav')
        p.keyboard.press('Enter')
        assert p.evaluate("document.activeElement.id")=='heading'
        for page in ['overview','processes','events','alerts','rules','history','integrations','reputation','intelligence']:
            p.focus(f'#rail [data-page={page}]')
            p.keyboard.press('Enter')
            p.wait_for_timeout(100)
            tree=c.send('Accessibility.getFullAXTree')['nodes']
            controls=[n for n in tree if not n.get('ignored') and n.get('role',{}).get('value') in ['button','searchbox','textbox','combobox','checkbox','slider','spinbutton']]
            unlabeled=[n['role']['value'] for n in controls if not n.get('name',{}).get('value','').strip()]
            print(tag,page,len(controls),unlabeled,flush=True)
            if unlabeled:
                print(p.evaluate("""[...document.querySelectorAll('input,select,textarea,button')].filter(e=>e.offsetWidth&&!e.innerText&&!e.labels?.length&&!e.title&&!e.getAttribute('aria-label')).map(e=>e.id||e.className)"""))
            assert controls and not unlabeled
            if tag=='en':
                print('untranslated',[k[:60] for k in p.locator('body').inner_text().splitlines() if re.search('[一-鿿]',k) and k.strip()!='繁中'][:8])
            if page=='events':
                p.focus('#grid')
                p.keyboard.press('ArrowDown')
                assert p.evaluate("document.getElementById(document.querySelector('#grid').getAttribute('aria-activedescendant')).getAttribute('aria-selected')==='true'")
                p.focus('#splitter')
                a=p.locator('#inspector').bounding_box()['height']
                p.keyboard.press('ArrowUp')
                assert p.locator('#inspector').bounding_box()['height']>a
                p.keyboard.press('Home')
                assert abs(p.locator('#inspector').bounding_box()['height']-a)<2
                p.keyboard.press('Control+f')
                assert p.evaluate('document.activeElement.id')=='query'
        choose(p,'alerts')
        p.focus('#queue [data-rule=ST-007]')
        p.keyboard.press('Enter')
        p.emulate_media(forced_colors='active',reduced_motion='reduce')
        assert p.evaluate("matchMedia('(forced-colors:active)').matches")
        p.screenshot(path=str(dest/(tag+'-contrast.png')))
        p.focus('#allEvidence')
        p.keyboard.press('Enter')
        assert p.evaluate('shown.map(x=>x.seq)')==[48,49,50,58,62,63]
        p.click('#backFromLens')
        p.emulate_media(forced_colors='none',reduced_motion='no-preference')
        p.click('#help')
        p.keyboard.press('Escape')
        assert not p.locator('dialog[open]').count()
    print('PASS keyboard, AX traversal and forced colors')
