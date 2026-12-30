"""One test process. Verify a GUI live archive, cold reopen and scoped Codex access."""
import argparse
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from codex_mcp import client
from desktop_integrations import configure_hook, retry
from desktop_live import configure, start, finished
from desktop_protection import (GUI, CLI, folder, desktop, ready, tab, password, done,
                                state, launch_share, lock, open_library, choose, offline)
from protection import opaque, call
from timeline_windows import wait
from webhook_lab import receiver


def verify(package, root, codex):
    app = root / "新 安裝"
    folder(package, app)
    exe = app / CLI
    db = app / "Data/history.secure.sqlite3"
    secret = secrets.token_urlsafe(27)
    actor = subprocess.Popen([sys.executable, "-B", "-S", "tests/desktop_traffic.py", str(root)])
    try:
        wait(root / "listener", 6)
        with desktop(app / GUI, portable_profile=True) as (p, _):
            ready(p, "timeline")
            state(p, "empty")
            choose(p, "history")
            # Exercise the archive shortcut, not just the settings screen.
            password(p, "#archive", secret)
            done(p, "unlocked")
            p.click("#confirmArchive")
            p.wait_for_function("()=>session.saved&&session.meta.archive_id===1&&!hist.pending")
            choose(p, "overview")
            configure(p, "basic", 6, actor.pid)
            p.check("#persist")
            assert "SQLCipher" in p.text_content("#persistHint")
            start(p, "basic")
            assert p.evaluate("!!session.header.network_etw")
            (root / "go").touch()
            wait(root / "ports", 5)
            finished(p)
            assert p.evaluate("session.meta.archive_id===2&&session.saved")
            assert p.evaluate("session.rows.filter(r=>r.event==='etw_tcp_connect').length===4")
            assert p.evaluate("session.rows.some(r=>r.event==='etw_udp_send')")
            with receiver() as (base, requests):
                tab(p, "hook")
                configure_hook(p, base + "/PRIVATE_TEST", secrets.token_hex(24), "always")
                assert p.is_visible("#linkBadge")
                p.click("#start")
                p.wait_for_selector("#hookNotice")
                assert "Webhook" in p.inner_text("#hookNotice")
                p.click("#capture [data-close]")
                lock(p)
                tab(p, "hook")
                p.wait_for_function("()=>linkState.hook.endpoint===null")
                assert not requests and not p.is_visible("#hookNotice")
            p.click("#start")
            p.wait_for_selector("#capture")
            assert not p.is_visible("#hookNotice") and not p.is_visible("#linkBadge")
            assert p.is_disabled("#persist") and not p.is_checked("#persist")
            p.keyboard.press("Escape")
            offline(exe)
    finally:
        (root / "end").touch()
        assert actor.wait(timeout=6)==0
    opaque(db, [secret, "etw_tcp_connect", "127.0.0.1", "localhost"])
    assert not (db.parent / "history.sqlite3").exists()
    verify_db = call(exe, "--db", "@vault", "verify", key=secret, pipe=True)
    assert verify_db["sessions_verified"] == 2 and verify_db["profiles_verified"] == 1
    print("PASS encrypted GUI first save and live auto-archive, 4 TCP connects, UDP, non-persistent Webhook cleared on lock", flush=True)
    with desktop(app / GUI, "--db", "@vault", portable_profile=True) as (p, _):
        ready(p,"timeline")
        state(p,"locked")
        tab(p)
        password(p, "#vaultPrimary", secret)
        done(p, "unlocked")
        open_library(p, 2)
        p.locator("#historyTable .hRestore").first.click()
        p.wait_for_function("()=>finished()&&session.meta.archive_id===2&&session.rows.length>0")
        assert p.evaluate("session.rows.filter(r=>r.event==='etw_tcp_connect').length===4")
        launch_share(p, "2", False)
        if codex:
            with client(codex, exe) as tool:
                approved=tool("list_sessions")
                assert approved["total"]==1 and approved["items"][0]["id"]==2
                events=tool("search_events",session=2,category="network",limit=50)
                assert events["total"]>=4 and all(r["pid"]==actor.pid for r in events["items"])
                assert "127.0.0.1" not in str(events)
                profile=tool("inspect_profile",session=2)
                assert profile["verified"] and "sha256" not in profile and "path" not in profile
                tool("search_events",session=1,fail=True)
                lock(p)
                assert not tool("list_sessions")["sharing"]
                print("PASS real Codex process verified S2 live PID and profile, S1 denied. Lock revoked same connection.", flush=True)
    offline(exe)
    print("PASS protected @vault cold reopen and replay", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("gui", type=Path)
    parser.add_argument("--codex", type=Path)
    opts = parser.parse_args()
    work = tempfile.TemporaryDirectory(dir="target", prefix="gui10-")
    try:
        verify(opts.gui.resolve().parent, Path(work.name).resolve(), opts.codex)
    finally:
        retry(work.cleanup)
