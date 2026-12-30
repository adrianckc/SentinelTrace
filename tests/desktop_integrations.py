"""Native portable relocation, configuration, and private webhook acceptance.
Only temporary copies of the two binaries are used. The optional live test
targets the test interpreter. No elevated collector or external receiver.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import tomllib

from desktop_driver import desktop, file_action
from desktop_ui import ready, choose
from desktop_history import archive, open_library
from desktop_live import configure, finished, start
from webhook_lab import receiver, check_record, cli


def retry(fn):
    for i in range(90):
        try:
            return fn()
        except OSError as exc:
            # Windows' CRT can translate a sharing violation to errno 13
            # without including the native Win32 code. Re-read the complete
            # directory after WebView2 finishes closing and pruning files.
            if i == 89 or not (isinstance(exc, (PermissionError, FileNotFoundError))
                               or getattr(exc, "winerror", None) in (5, 32, 33, 145)):
                raise
            time.sleep(.25)


def action(p, name, kind, ok=True):
    before = p.evaluate("linkState.serial")
    p.click("#hook" + name)
    p.wait_for_function("n=>linkState.serial>n&&!linkState.hook.busy",arg=before,timeout=14000)
    result = p.evaluate("linkState.hook.receipt")
    assert result["kind"] == kind and result["ok"] == ok, result
    return result.get("result")


def config(p, root, proc):
    choose(p,"integrations")
    assert p.evaluate("!!linkState.config.portable && linkState.config.cli_exists")
    assert Path(p.evaluate("linkState.config.database")) == root/"Data"/"history.sqlite3"
    def server():
        return json.loads(p.text_content("#mcpConfig"))["mcpServers"]["sentineltrace"]
    assert server()=={"command":str(root/"sentineltrace.exe"),"args":["--mcp","--demo"]}
    p.select_option("#mcpSource","archive")
    assert p.is_disabled("#mcpCopy")
    for bad in ["1,1","3,,4","0","1;2","-1",",".join(str(i+1) for i in range(21))]:
        p.fill("#mcpIds",bad)
        assert p.is_disabled("#mcpCopy")
    p.fill("#mcpIds","1, 2")
    assert server()["args"]==["--mcp","--db","@portable","--sessions","1,2"]
    test_pack=root.parent/"test pack.json"
    shutil.copyfile("Example-intel.json",test_pack)
    file_action(p,proc,"#mcpPack",test_pack,save=False)
    p.wait_for_function("()=>!!linkState.pack")
    assert server()["args"][-2:]==["--intel",str(test_pack)]
    assert p.locator("#mcpTools span").count()==7
    p.click("#mcpRemove")
    assert "--intel" not in server()["args"]
    p.check("#mcpDetails")
    expected=server()
    assert expected["args"][-1]=="--details"
    p.click("#mcpToml")
    assert tomllib.loads(p.text_content("#mcpConfig"))["mcp_servers"]["sentineltrace"]==expected
    p.click("#mcpJson")
    p.check("#mcpAll")
    assert server()["args"]==["--mcp","--db","@portable","--details"] and p.is_disabled("#mcpIds")
    p.click("[data-link-tab=storage]")
    assert str(root/"Data"/"WebView2") in p.text_content("#storagePaths")
    p.click("[data-link-tab=hook]")
    assert p.is_disabled("#hookSend") and p.is_disabled("#hookTest")
    print("PASS MCP JSON and Codex TOML, demo default, session limits, opt-in details and Data paths",flush=True)


def configure_hook(p, url, key, mode):
    p.fill("#hookUrl",url)
    p.fill("#hookSecret",key)
    p.select_option("#hookMode",mode)
    action(p,"Apply","configure")
    assert not p.input_value("#hookUrl") and not p.input_value("#hookSecret")
    assert p.evaluate("linkState.hook.endpoint.mode")==mode
    for value in [key, "PRIVATE_TEST"]:
        assert value not in p.text_content("body") and value not in p.evaluate("JSON.stringify(linkState)")


def run(root, preview, live):
    original=root/"繁體 測試 A"
    moved=root/"已搬移 B"
    assert original.resolve().parent==moved.resolve().parent==root and not moved.exists()
    gui="sentineltrace-desktop.exe"
    cli_name="sentineltrace.exe"
    info=cli(original/cli_name,"--portable")
    assert info["enabled"] and Path(info["directory"])==original
    assert not (original/"Data").exists()
    key=secrets.token_hex(20)
    with receiver() as (base,records):
        with desktop(original/gui,"--db",original/"Data"/"history.sqlite3",portable_profile=True) as (p,proc):
            ready(p,"timeline")
            db=original/"Data"/"history.sqlite3"
            assert not db.exists() and (db.parent/"WebView2").is_dir()
            archive(p,1)
            config(p,original,proc)
            action(p,"Preview","preview")
            expected=cli(original/cli_name,"--webhook","preview","--db","@portable","--sessions","1")
            assert json.loads(p.text_content("#hookPayload"))==expected
            for w,h in [(900,600),(1140,700),(1376,878)]:
                p.set_viewport_size(dict(width=w,height=h))
                p.wait_for_function("""()=>['rail','integrations','linkHook'].every(n=>$(n).scrollWidth<=$(n).clientWidth &&
                  $(n).scrollHeight<=$(n).clientHeight+1)""")
            if preview:
                preview.mkdir(parents=True,exist_ok=True)
                snap=preview/"Webhook.png"
                assert not snap.exists() and "PRIVATE_TEST" not in p.inner_text("body")
                p.set_viewport_size(dict(width=1376,height=980))
                p.wait_for_selector("#toast",state="hidden",timeout=8000)
                assert p.evaluate("$('hookPayload').scrollHeight <= $('hookPayload').clientHeight")
                p.screenshot(path=snap,animations="disabled")
            p.fill("#hookUrl","http://192.0.2.1/PRIVATE_TEST")
            action(p,"Apply","settings",False)
            assert p.is_disabled("#hookTest") and not records
            configure_hook(p,base+"/hook/PRIVATE_TEST?value=PRIVATE_TEST",key,"always")
            assert p.is_disabled("#hookSend") and not records
            action(p,"Test","test")
            assert len(records)==1 and check_record(records[0],key.encode())["type"]=="sentineltrace.test"
            action(p,"Preview","preview")
            previewed=json.loads(p.text_content("#hookPayload"))
            assert len(records)==1
            receipt=action(p,"Send","send")
            assert receipt["signed"] and receipt["status"]==202
            assert len(records)==2 and check_record(records[1],key.encode())==previewed==expected
            assert p.is_disabled("#hookSend")
            old=p.evaluate("session.id")
            p.click("#sample")
            ready(p,"timeline",old)
            assert len(records)==2
            if live:
                configure(p,"basic",3,os.getpid())
                assert p.is_visible("#hookNotice") and p.is_visible("#linkBadge")
                start(p,"basic")
                finished(p)
                p.wait_for_function("()=>linkState.hook.receipt?.kind==='auto' && !linkState.hook.busy")
                assert len(records)==3 and check_record(records[2],key.encode())["data"]["events"]>0
                assert p.evaluate("linkState.hook.receipt.ok")
            choose(p,"integrations")
            p.click("[data-link-tab=hook]")
            configure_hook(p,base+"/fail/PRIVATE_TEST",key,"off")
            action(p,"Test","test",False)
            assert "503" in p.inner_text("#hookReceipt") and "PRIVATE_" not in p.inner_text("body")
            action(p,"Off","disconnect")
            assert not p.is_visible("#linkBadge")
            assert p.is_disabled("#hookTest") and not p.evaluate("linkState.hook.endpoint")
            configure_hook(p,base+"/PRIVATE_TEST",key,"matches")
            print("PASS GUI signed test and one-shot preview, no replay send, HTTP failure, disconnect, live =",live,flush=True)
        assert len(records)==(4 if live else 3)
        assert cli(original/cli_name,"--db","@portable","verify")["integrity"]=="ok"
        digest=hashlib.sha256(db.read_bytes()).digest()
        # Unlike a forced delete, a rename is only possible after Windows
        # releases the browser profile and the SQLite file.
        retry(lambda:original.rename(moved))
        assert not original.exists()
        assert hashlib.sha256((moved/"Data"/db.name).read_bytes()).digest()==digest
        assert Path(cli(moved/cli_name,"--portable")["data"])==moved/"Data"
        with desktop(moved/gui,portable_profile=True) as (p,proc2):
            ready(p,"timeline")
            open_library(p,1)
            choose(p,"integrations")
            assert json.loads(p.text_content("#mcpConfig"))["mcpServers"]["sentineltrace"]["command"]==str(moved/cli_name)
            p.select_option("#mcpSource","archive")
            p.fill("#mcpIds","1")
            file_action(p,proc2,"#mcpPack",root/"test pack.json",save=False)
            p.wait_for_function("()=>!!linkState.pack")
            p.click("#mcpToml")
            generated=tomllib.loads(p.text_content("#mcpConfig"))["mcp_servers"]["sentineltrace"]
            assert generated["command"]==str(moved/cli_name)
            assert generated["args"]==["--mcp","--db","@portable","--sessions","1","--intel",str(root/"test pack.json")]
            meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                  "io.modelcontextprotocol/clientInfo":{"name":"portable","version":"1"},
                  "io.modelcontextprotocol/clientCapabilities":{}}
            request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                "_meta":meta,"name":"sentineltrace_hunt","arguments":{"sessions":[1]}}}
            result=subprocess.run([generated["command"],*generated["args"]],cwd=root,
                                  input=(json.dumps(request)+"\n").encode(),capture_output=True,timeout=15,check=True)
            hunt=json.loads(result.stdout)["result"]["structuredContent"]
            assert not result.stderr and hunt["total_hits"]==5 and hunt["stats"]["events"]==64
            assert all("title" not in item and "id" not in item for item in hunt["items"])
            print("PASS GUI-generated TOML launched from a different directory, correct scoped MCP database and pack")
            p.click("[data-link-tab=hook]")
            assert p.is_disabled("#hookTest") and not p.evaluate("linkState.hook.endpoint")
            assert not p.input_value("#hookSecret") and not p.input_value("#hookUrl")
        assert not original.exists() and len(records)==(4 if live else 3)
    assert cli(moved/cli_name,"--db","@portable","sessions")["total"]==1
    def inspect():
        for f in (moved/"Data").rglob("*"):
            if f.is_file():
                data=f.read_bytes()
                for needle in ("PRIVATE_TEST", key):
                    assert needle.encode() not in data and needle.encode("utf-16le") not in data, f.name
    retry(inspect)
    print("PASS moved Unicode folder, identical database, reopened history, no endpoint credentials found in Data",flush=True)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("gui",type=Path)
    ap.add_argument("--preview",type=Path)
    ap.add_argument("--live",action="store_true")
    args=ap.parse_args()
    assert __debug__
    package=args.gui.resolve().parent
    temp=tempfile.TemporaryDirectory(dir="target",prefix="portable09-")
    root=Path(temp.name).resolve()
    assert root.parent==Path("target").resolve()
    dest=root/"繁體 測試 A"
    dest.mkdir()
    try:
        for name in ["sentineltrace.exe","sentineltrace-desktop.exe","SentinelTrace.portable"]:
            src=package/name
            if name=="SentinelTrace.portable" and not src.exists():
                src=Path(name)
            shutil.copyfile(src,dest/name)
        run(root,args.preview,args.live)
        # A separate developer-style copy has no marker. An explicit flag
        # must use the same layout without the current working directory.
        alt=root/"unmarked"
        alt.mkdir()
        for name in ["sentineltrace.exe","sentineltrace-desktop.exe"]:
            shutil.copyfile(package/name,alt/name)
        exe=alt/"sentineltrace.exe"
        assert cli(exe,"--portable")["enabled"] is False
        cli(exe,"--db","@portable","sessions",fail=True)
        assert not (alt/"Data").exists()
        cli(exe,"--db","@portable","import","--demo",fail=True)
        assert not (alt/"Data"/"history.secure.sqlite3").exists()
        cli(exe,"--db",alt/"Data"/"history.sqlite3","import","--demo")
        assert (alt/"Data"/"history.sqlite3").is_file()
        with desktop(alt/"sentineltrace-desktop.exe","--portable",portable_profile=True) as (page,_):
            ready(page,"timeline")
            open_library(page,1)
            assert Path(page.evaluate("linkState.config.portable"))==alt/"Data"
        print("PASS explicit portable flag and first CLI import, read-only request creates no database")
    finally:
        retry(temp.cleanup)

if __name__=="__main__":
    main()
