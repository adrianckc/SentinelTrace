"""Real WebView2, Windows file pickers and local MCP. Temporary copies only."""
import argparse,json,secrets,shutil,tempfile,tomllib,subprocess
from pathlib import Path
from desktop_driver import desktop,file_action
from desktop_ui import ready,choose
from desktop_history import archive,open_library
from desktop_integrations import retry
from protection import call,sha,opaque
from mcp_lab import raw,tool,projected
from codex_mcp import client

GUI="sentineltrace-desktop.exe"
CLI="sentineltrace.exe"
MARK="SentinelTrace.portable"

def tab(p,kind="security"):
    choose(p,"integrations")
    p.click(f"[data-link-tab={kind}]")
def state(p,kind):
    p.wait_for_function("k=>!protection.working&&protection.info?.state===k",arg=kind,timeout=15000)
def done(p,kind):
    p.wait_for_function("()=>!protection.working",timeout=16000)
    assert p.evaluate("protection.info.kind")==kind,(kind,p.inner_text("#securityReceipt"))
def password(p,selector,key,file=None,save=True,repeat=None):
    p.click(selector)
    p.fill("#vaultKey",key)
    if p.is_visible("#vaultRepeat"):
        p.fill("#vaultRepeat",repeat if repeat is not None else key)
    if file:
        file_action(p,file[0],"#secureSubmit",file[1],save=save)
    else:
        p.click("#secureSubmit")
    if repeat is not None and repeat!=key:
        assert p.is_visible("#secureError")
        p.click("#secureCancel")
        return
    p.wait_for_function("()=>!protection.working&&!$('secureDialog').open",timeout=17000)
    assert not p.input_value("#vaultKey") and not p.input_value("#vaultRepeat")

def launch_share(p,ids,pack):
    tab(p,"mcp")
    p.select_option("#mcpSource","desktop")
    assert p.is_visible("#shareFields")
    p.fill("#shareIds","1,1")
    assert p.is_disabled("#shareStart")
    p.fill("#shareIds",ids)
    p.set_checked("#shareIntel",pack)
    p.click("#shareStart")
    p.click("#confirmShare")
    p.wait_for_function("()=>!protection.working",timeout=9000)
    assert p.is_visible("#shareQuickStop"),p.inner_text("#toast")
    assert p.evaluate("protection.info.share.sessions")==list(map(int,ids.split(",")))
    assert 0<p.evaluate("protection.info.share.seconds")<=900

def lock(p):
    tab(p)
    p.click("#vaultPrimary")
    with p.expect_navigation(wait_until="domcontentloaded",timeout=10000):
        p.click("#confirmLock")
    p.wait_for_function("()=>typeof protection!=='undefined' && protection.info?.state==='locked' && finished()",timeout=15000)
    assert p.evaluate("session.offset===0&&!protection.info.share&&!hist.result")

def offline(exe):
    v=projected(raw(exe,["--desktop"],[tool("list_sessions")])[0])
    assert v["total"]==0 and v["source"]=="desktop" and not v["sharing"]
def grant_test(p,exe,codex):
    offline(exe)
    launch_share(p,"1",True)
    for w,h in [(900,600),(1140,700),(1376,878)]:
        p.set_viewport_size(dict(width=w,height=h))
        assert p.evaluate("['footer','#integrations','#linkMcp'].every(sel=>{const e=document.querySelector(sel);return e.scrollWidth<=e.clientWidth+1})"),(w,h)
        assert p.evaluate("document.querySelector('#shareQuickStop').getBoundingClientRect().right<=innerWidth")
    request=[tool("list_sessions"),tool("search_events",session=2),tool("search_events",category="alert"),
             tool("hunt",sessions=[1]),tool("list_sessions",source="demo"),tool("search_events",q="forbidden")]
    replies=raw(exe,["--desktop"],request)
    sessions=projected(replies[0])
    assert sessions["total"]==1 and sessions["source"]=="desktop" and sessions["sharing"]
    assert sessions["items"][0]["id"]==1 and "label" not in sessions["items"][0] and not sessions["details_enabled"]
    assert replies[1]["result"]["isError"]
    assert projected(replies[2])["total"]==3 and projected(replies[3])["total_hits"]==5
    assert projected(replies[4])["total"]==3 and projected(replies[4])["source"]=="demo"
    assert replies[5]["error"]["code"]==-32602
    assert all(x not in json.dumps(replies) for x in ("Example.ndjson","sample-client.exe","198.51.100.53"))
    print("PASS opt-in share, 1-of-2 sessions, explicit demo, 3 alerts, 5 hits, no text query or out-of-scope access",flush=True)
    if codex:
        with client(codex,exe) as query:
            assert query("list_sessions")["total"]==1
            alerts=query("search_events",category="alert")["items"]
            item=next(i for i in alerts if i["rule"]=="ST-007")
            evidence=query("alert_evidence",session=1,pos=item["pos"])
            assert evidence["source"]=="desktop"
            assert query("hunt",sessions=[1])["total_hits"]==5
            query("search_events",session=2,fail=True)
            p.click("#shareQuickStop")
            done(p,"revoked")
            assert not query("list_sessions")["sharing"]
            query("search_events",session=1,fail=True)
            print("PASS running Codex app-server read approved GUI evidence and lost access immediately on revoke",flush=True)
    else:
        p.click("#shareQuickStop")
        done(p,"revoked")
    offline(exe)
    launch_share(p,"2",False)
    assert projected(raw(exe,["--desktop"],[tool("list_sessions")])[0])["items"][0]["id"]==2
    lock(p)
    offline(exe)
    print("PASS regrant, lock, view cleared and share stopped",flush=True)

def folder(package,root):
    root.mkdir()
    for name in (GUI,CLI,MARK):
        source=package/name
        shutil.copyfile(source if source.exists() else Path(name),root/name)

def fresh(package,root,codex,images):
    original=root/"繁體 測試"
    moved=root/"新位置 A"
    folder(package,original)
    exe=original/CLI
    db=original/"Data/history.secure.sqlite3"
    prefs=original/"Data/settings.json"
    snapshot=root/"備份.secure.sqlite3"
    backup=root/"測試 設定.stsettings"
    key="編碼"+secrets.token_urlsafe(26)
    settingkey=secrets.token_urlsafe(24)
    wrong=secrets.token_urlsafe(24)
    info=call(exe,"--portable")
    assert info["enabled"] and Path(info["database"])==db and not db.parent.exists()
    with desktop(original/GUI, "--intel", Path("Example-intel.json").resolve(),
                 "--exceptions", Path("exceptions.example.json").resolve(),
                 portable_profile=True) as (p,proc):
        ready(p,"timeline")
        state(p,"empty")
        assert not db.exists() and not prefs.exists()
        assert p.evaluate("policy==='exceptions.example.json'")
        tab(p,"storage")
        p.click("#checkPortable")
        p.wait_for_function("()=>!protection.working&&$('portableReceipt').textContent.includes('讀寫正常')")
        assert "WebView2 " in p.inner_text("#portableReceipt") and not db.exists()
        probe=call(exe,"--portable","check")
        assert probe["writable"] and probe["desktop"] and probe["cli"] and probe["enabled"]
        assert not list(db.parent.glob(".check-*")) and not db.exists() and not prefs.exists()
        tab(p)
        for w,h in [(900,600),(1140,700),(1376,878)]:
            p.set_viewport_size(dict(width=w,height=h))
            assert p.evaluate("['linkSecurity','integrations','linkTabs'].every(k=>$(k).scrollWidth<=$(k).clientWidth+1)"),(w,h)
            if images:
                p.screenshot(path=images/f"check-{w}.png",animations="disabled")
        password(p,"#vaultPrimary",key,repeat=wrong)
        assert not db.exists()
        password(p,"#vaultPrimary",key)
        done(p,"unlocked")
        state(p,"open")
        assert db.exists() and not prefs.exists()
        archive(p,1)
        call(exe,"--db","@portable","import","Example.pcapng",key=key)
        open_library(p,2)
        tab(p)
        file_action(p,proc,"#vaultSnapshot",snapshot)
        done(p,"written")
        assert call(exe,"--db",snapshot,"verify",key=key)["sessions_verified"]==2
        opaque(snapshot,[key])
        choose(p,"reputation")
        p.click("#manageYara")
        yara=root/"範例.yar"
        shutil.copyfile("Example.yar",yara)
        file_action(p,proc,"#modal .primary",yara,save=False)
        p.wait_for_function("()=>!hist.pending&&rep.rules?.rules.count===1")
        tab(p)
        p.fill("#prefSeconds","47")
        p.fill("#prefDns","10053")
        p.select_option("#prefCapture","basic")
        p.select_option("#prefFormat","toml")
        p.click("#savePreferences")
        done(p,"saved")
        saved=json.loads(prefs.read_bytes())
        assert saved==dict(version=1,seconds=47,dns_port=10053,startup="demo",capture="basic",mcp_format="toml",inspect=True)
        p.check("#includeRules")
        password(p,"#backupSettings",settingkey,(proc,backup))
        done(p,"written")
        opaque(backup,[key,settingkey,"Example_Local_Tag","10053"])
        p.fill("#prefSeconds","23")
        p.click("#savePreferences")
        done(p,"saved")
        before=sha(prefs)
        password(p,"#restoreSettings",wrong,(proc,backup),False)
        assert p.is_visible("#securityReceipt.linkFail") and before==sha(prefs) and not p.is_visible("#confirmRestore")
        for method in ("cancel","escape","close"):
            password(p,"#restoreSettings",settingkey,(proc,backup),False)
            assert p.is_visible("#confirmRestore") and p.evaluate("!!protection.info.preview.intel")
            p.check("#restoreRules")
            if method=="escape":
                p.keyboard.press("Escape")
            elif method=="close":
                p.click("#modal [data-close]")
            else:
                p.locator("#modal .dialogFoot button",has_text="取消").click()
            p.wait_for_function("()=>!protection.working&&protection.info.kind==='cancel'&&!protection.info.preview")
            assert not p.locator("#confirmRestore").count() and before==sha(prefs)
            assert p.input_value("#prefSeconds")=="23"
        print("PASS Cancel, Escape and dialog close discard the native and UI previews without applying preferences or rules",flush=True)
        password(p,"#restoreSettings",settingkey,(proc,backup),False)
        assert p.is_visible("#confirmRestore") and before==sha(prefs) and not p.is_checked("#restoreRules")
        assert p.evaluate("!!protection.info.preview.intel&&protection.info.preview.yara.count===1&&protection.info.preview.exceptions")
        p.click("#confirmRestore")
        done(p,"restored")
        assert json.loads(prefs.read_bytes())==saved and p.input_value("#seconds")=="47"
        p.click("#undoPreferences")
        done(p,"undo")
        assert before==sha(prefs)
        p.fill("#prefSeconds","47")
        p.click("#savePreferences")
        done(p,"saved")
        print("PASS GUI create, save, snapshot, preferences, protected backup, wrong password, preview, restore, undo",flush=True)
        grant_test(p,exe,codex)
        tab(p)
        password(p,"#vaultPrimary",wrong)
        state(p,"locked")
        assert p.is_visible("#securityReceipt.linkFail")
        password(p,"#vaultPrimary",key)
        done(p,"unlocked")
        open_library(p,2)
        launch_share(p,"1",False)
        assert not p.is_visible("#shareStart")
    retry(lambda:offline(exe))
    before=sha(db)
    retry(lambda:original.rename(moved))
    db=moved/"Data"/db.name
    assert sha(db)==before
    exe=moved/CLI
    with desktop(moved/GUI,portable_profile=True) as (p,proc):
        ready(p,"timeline")
        state(p,"locked")
        tab(p)
        assert p.input_value("#prefSeconds")=="47" and p.input_value("#dnsPort")=="10053"
        assert p.evaluate("!it.pack&&!protection.info.share&&!policy&&!rep.rules")
        password(p,"#vaultPrimary",key)
        done(p,"unlocked")
        password(p,"#restoreSettings",settingkey,(proc,backup),False)
        p.check("#restoreRules")
        with p.expect_navigation(wait_until="domcontentloaded",timeout=10000):
            p.click("#confirmRestore")
        p.wait_for_function("()=>typeof protection!=='undefined'&&!!it.pack&&protection.info?.state==='open'&&finished()")
        assert p.evaluate("rep.rules?.rules.count===1") and "1 條" in p.text_content("#manageYara")
        assert p.evaluate("policy==='備份例外'&&session.alertTotal===3") and p.is_visible("#policyBadge")
        print("PASS restored IOC/Sigma, YARA and exception file. Expired example still suppresses no alerts.", flush=True)
        open_library(p,2)
        tab(p,"mcp")
        p.select_option("#mcpSource","desktop")
        generated=tomllib.loads(p.text_content("#mcpConfig"))["mcp_servers"]["sentineltrace"]
        assert generated=={"command":str(exe),"args":["--mcp","--desktop"]}
        tab(p)
        p.select_option("#prefStartup","empty")
        p.click("#savePreferences")
        done(p,"saved")
    with desktop(moved/GUI,portable_profile=True) as (p,_):
        p.wait_for_function("()=>typeof protection!=='undefined'&&protection.info?.state==='locked'&&finished()")
        assert p.evaluate("session.offset===0&&!it.pack&&!protection.info.share&&!policy&&!rep.rules")
    def check_data():
        for path in db.parent.rglob("*"):
            if not path.is_file():continue
            contents=path.read_bytes()
            for secret in [key,settingkey,wrong]:
                assert secret.encode() not in contents and secret.encode("utf-16le") not in contents
    retry(check_data)
    assert sha(db)==before and not (db.parent/"history.sqlite3").exists()
    print("PASS close/revoke, move, relock, settings reload, optional rule restore, new path, blank start, test passwords absent from Data",flush=True)

    restored=root/"空白 目的地"
    folder(package,restored)
    restored_db=restored/"Data"/db.name
    original_hash=sha(snapshot)
    with desktop(restored/GUI,portable_profile=True) as (p,proc):
        ready(p,"timeline")
        tab(p)
        state(p,"empty")
        password(p,"#vaultRecover",wrong,(proc,snapshot),False)
        assert p.is_visible("#securityReceipt.linkFail") and not restored_db.exists()
        password(p,"#vaultRecover",key,(proc,snapshot),False)
        done(p,"unlocked")
        assert not p.is_visible("#vaultRecover") and not (restored_db.parent/"settings.json").exists()
        open_library(p,2)
    assert sha(snapshot)==original_hash and sha(restored_db)!=original_hash
    assert call(restored/CLI,"--db","@portable","verify",key=key)["sessions_verified"]==2
    print("PASS GUI restore to a fresh installation requires the correct key, retains backup and verifies both sessions",flush=True)

def migrate(package,root,previous):
    install=root/"legacy"
    folder(package,install)
    parent=install/"Data"
    parent.mkdir()
    plain=parent/"history.sqlite3"
    vault=parent/"history.secure.sqlite3"
    call(previous or install/CLI,"--db",plain,"import","--demo")
    old=sha(plain)
    key=secrets.token_urlsafe(27)
    with desktop(install/GUI,portable_profile=True) as (p,_):
        ready(p,"timeline")
        state(p,"plain")
        open_library(p,1)
        tab(p)
        password(p,"#vaultPrimary",key)
        done(p,"unlocked")
        assert vault.exists() and p.is_visible("#plainWarning")
        assert Path(p.evaluate("linkState.config.database"))==vault
        open_library(p,1)
    assert sha(plain)==old and Path(call(install/CLI,"--portable")["database"])==vault
    assert call(install/CLI,"--db","@portable","verify",key=key)["sessions_verified"]==1
    call(install/CLI,"--db","@portable","sessions",fail=True)
    print("PASS desktop migration keeps plaintext input unchanged and prefers locked SQLCipher copy",flush=True)

if __name__=="__main__":
    assert __debug__
    ap=argparse.ArgumentParser()
    ap.add_argument("gui",type=Path)
    ap.add_argument("--previous",type=Path)
    ap.add_argument("--codex",type=Path)
    ap.add_argument("--images",type=Path)
    opt=ap.parse_args()
    if opt.images:
        assert opt.images.resolve().is_relative_to(Path("target").resolve())
        opt.images.mkdir(exist_ok=True)
    temporary=tempfile.TemporaryDirectory(dir="target",prefix="gui10-")
    try:
        root=Path(temporary.name).resolve()
        package=opt.gui.resolve().parent
        fresh(package,root,opt.codex,opt.images)
        migrate(package,root,opt.previous)
    finally:
        retry(temporary.cleanup)
