"""Exercise production's actual 15-minute MCP grant. No timer overrides."""
import argparse
from pathlib import Path
import secrets
import tempfile
import time
from desktop_protection import (CLI, GUI, desktop, folder, ready, tab, password,
                                done, archive, launch_share, retry, offline)
from mcp_lab import raw, tool, projected


def verify(app, root, freeze):
    app_dir = root / "expiry"
    folder(app, app_dir)
    exe = app_dir / CLI
    with desktop(app_dir / GUI, portable_profile=True) as (page, proc):
        ready(page, "timeline")
        tab(page)
        password(page, "#vaultPrimary", secrets.token_urlsafe(32))
        done(page, "unlocked")
        archive(page, 1)
        if not freeze:
            tab(page)
            prefs = root / "preferences.stsettings"
            key = secrets.token_urlsafe(32)
            password(page, "#backupSettings", key, (proc, prefs))
            done(page, "written")
        launch_share(page, "1", False)
        start = time.monotonic()
        assert page.evaluate("protection.info.share.seconds") >= 895
        if freeze:
            # A suspended page cannot run the JS countdown. The native
            # monotonic deadline must still reject a fresh client request.
            web = page.context.new_cdp_session(page)
            web.send("Page.setWebLifecycleState", {"state": "frozen"})
            print("WebView2 page suspended during native expiry test", flush=True)
        for second in [0, 890]:
            if second and not freeze:
                # Cancelling a restore refreshes the visible status. It must
                # preserve the original grant deadline, never renew it.
                page.wait_for_timeout(max(0, (start + 25 - time.monotonic()) * 1000))
                tab(page)
                password(page, "#restoreSettings", key, (proc, prefs), False)
                page.wait_for_selector("#confirmRestore")
                page.keyboard.press("Escape")
                page.wait_for_function("()=>!protection.working&&protection.info.kind==='cancel'&&!protection.info.preview")
                remaining = page.evaluate("protection.info.share.seconds")
                assert 0 < remaining <= 875
                assert not (app_dir / "Data/settings.json").exists()
                print(f"PASS cancelling restore left {remaining}s on active grant", flush=True)
            page.wait_for_timeout(max(0, (start + second - time.monotonic()) * 1000))
            current = projected(raw(exe, ["--desktop"], [tool("list_sessions")])[0])
            assert current["sharing"] and [i["id"] for i in current["items"]] == [1]
            print(f"PASS active grant at {time.monotonic()-start:.2f}s", flush=True)
        page.wait_for_timeout(max(0, (start + 902 - time.monotonic()) * 1000))
        offline(exe)
        if freeze:
            web.send("Page.setWebLifecycleState", {"state": "active"})
            web.detach()
        assert page.evaluate("protection.info.state") == "open"
        page.wait_for_selector("#shareQuickStop", state="hidden", timeout=65000)
        print(f"PASS grant expired at check {time.monotonic()-start:.2f}s with archive still unlocked", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("gui", type=Path)
    parser.add_argument("--suspend-ui", action="store_true")
    opt = parser.parse_args()
    work = tempfile.TemporaryDirectory(dir="target", prefix="gui10-expiry-")
    try:
        verify(opt.gui.resolve().parent, Path(work.name).resolve(), opt.suspend_ui)
    finally:
        retry(work.cleanup)
