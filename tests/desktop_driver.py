"""Windows-only Playwright driver for the actual Rust WebView2 application.

Inject a loopback CDP port only into a new, isolated test process. Neither the
release binary nor a system browser is configured to listen for debugging.
"""
import contextlib
import ctypes
from ctypes import wintypes as wt
import os
from pathlib import Path
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time
from playwright.sync_api import sync_playwright

user = ctypes.WinDLL("user32", use_last_error=True)
EnumProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
user.EnumWindows.argtypes = [EnumProc, wt.LPARAM]
user.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]


def windows(pid):
    result = []

    @EnumProc
    def collect(handle, _):
        owner = wt.DWORD()
        user.GetWindowThreadProcessId(handle, ctypes.byref(owner))
        if owner.value == pid:
            title = ctypes.create_unicode_buffer(256)
            cls = ctypes.create_unicode_buffer(128)
            user.GetWindowTextW(handle, title, len(title))
            user.GetClassNameW(handle, cls, len(cls))
            result.append((handle, cls.value, title.value))
        return True

    user.EnumWindows(collect, 0)
    return result


def close_window(proc):
    for handle, cls, title in windows(proc.pid):
        if cls == "#32770" or title.startswith("SentinelTrace"):
            user.PostMessageW(handle, 0x0010, 0, 0)
    return proc.wait(timeout=20)


@contextlib.contextmanager
def desktop(executable, *args, portable_profile=False, scale=None):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    profile = tempfile.TemporaryDirectory(prefix="wv09-", dir=Path("target").resolve())
    path = Path(profile.name)
    assert path.parent == Path("target").resolve()
    env = os.environ.copy()
    if portable_profile:
        # Only call with a freshly extracted copy in an isolated test directory.
        path = Path(executable).resolve().parent / "Data" / "WebView2"
        assert Path("target").resolve() in path.parents
        env.pop("WEBVIEW2_USER_DATA_FOLDER", None)
    else:
        env["WEBVIEW2_USER_DATA_FOLDER"] = str(path)
    prior_ports = {f:f.stat().st_mtime_ns for f in path.rglob("DevToolsActivePort")}
    env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = "--remote-debugging-port=0 --remote-debugging-address=127.0.0.1 --disable-background-networking"
    if scale is not None:
        assert scale in (1.25,1.5)
        env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] += f" --force-device-scale-factor={scale}"
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    proc = subprocess.Popen([str(Path(executable).resolve()), *map(str,args)], startupinfo=si, env=env)
    try:
        limit = time.monotonic() + 20
        while time.monotonic() < limit and proc.poll() is None:
            ports = [f for f in path.rglob("DevToolsActivePort") if f.stat().st_mtime_ns != prior_ports.get(f)]
            if ports and ports[0].stat().st_size:
                break
            time.sleep(.1)
        else:
            raise RuntimeError("WebView2 startup failed", proc.poll(), [(c,t) for _,c,t in windows(proc.pid)])
        port = int(ports[0].read_text().splitlines()[0])
        assert 0 < port <= 65535
        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}", timeout=10000)
            context = browser.contexts[0]
            page = context.pages[0] if context.pages else context.wait_for_event("page", timeout=10000)
            page.set_default_timeout(5500)
            page.wait_for_url("https://sentinel.localhost/", timeout=9000)
            exceptions = []
            outbound = []
            page.on("pageerror", lambda exc: exceptions.append(str(exc)))
            page.on("request", lambda req: outbound.append(req.url.split(":")[0]) if not req.url.startswith("https://sentinel.localhost/") else None)
            yield page, proc
            assert not exceptions, exceptions
            assert not outbound, outbound
    finally:
        try:
            if proc.poll() is None:
                try:
                    assert close_window(proc) == 0
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(timeout=5)
                    raise
        finally:
            for retry in range(80):
                try:
                    profile.cleanup()
                    break
                except OSError as e:
                    if retry == 79 or e.winerror not in (5, 32, 145):
                        raise
                    time.sleep(.25)


# Use only the common file dialog belonging to this test application.
# No desktop-wide keystrokes, clicks, clipboard access or UAC interaction.
user.EnumChildWindows.argtypes = [wt.HWND, EnumProc, wt.LPARAM]
user.GetDlgCtrlID.argtypes = [wt.HWND]
user.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user.GetDlgItem.restype = wt.HWND
user.FindWindowExW.argtypes = [wt.HWND, wt.HWND, wt.LPCWSTR, wt.LPCWSTR]
user.FindWindowExW.restype = wt.HWND
user.IsWindowVisible.argtypes = [wt.HWND]
user.SendMessageTimeoutW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM, wt.UINT, wt.UINT, ctypes.POINTER(ctypes.c_size_t)]
user.SendMessageTimeoutW.restype = wt.LPARAM


def complete_dialog(proc, path):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline and proc.poll() is None:
        for handle, cls, title in windows(proc.pid):
            if cls != "#32770" or not user.IsWindowVisible(handle):
                continue
            if title not in (
                "另存新檔", "Save As",
                "儲存為新檔案", "Save as New File",
                "開啟時間線或封包記錄", "Open Timeline or Packet Capture",
                "載入例外並重新分析", "Load Exceptions and Reanalyze",
                "匯出調查報告", "Export Investigation Report",
                "載入本機 YARA 規則", "Load Local YARA Rules",
                "選擇要分析的本機檔案", "Select the local file to analyze",
                "載入本機威脅情報", "Load Local Threat Intelligence",
                "選擇供 MCP 使用的本機情報檔案", "Select a local intelligence file for MCP",
                "另存情報檔案", "Save Intelligence File As",
                "儲存加密設定備份", "Save Encrypted Settings Backup",
                "檢查加密設定備份", "Check Encrypted Settings Backup",
                "儲存加密歷史庫副本", "Save Encrypted Archive Copy",
                "還原加密歷史庫", "Restore Encrypted Archive",
            ):
                continue
            combo = user.GetDlgItem(handle, 1148)
            edit = user.FindWindowExW(combo, None, "Edit", None) if combo else None
            edit = edit or user.GetDlgItem(handle, 1152)
            if not edit:
                matched = []

                @EnumProc
                def locate(child, _):
                    kind = ctypes.create_unicode_buffer(48)
                    user.GetClassNameW(child, kind, len(kind))
                    if (kind.value == "Edit" and user.GetDlgCtrlID(child) in (1001, 1148)
                            and user.IsWindowVisible(child)):
                        matched.append(child)
                    return True

                user.EnumChildWindows(handle, locate, 0)
                if len(matched) != 1:
                    continue
                edit = matched[0]
            buf = ctypes.create_unicode_buffer(str(path))
            result = ctypes.c_size_t()
            if not user.SendMessageTimeoutW(edit, 12, 0, ctypes.addressof(buf), 2, 2500, ctypes.byref(result)):
                raise RuntimeError("filename control did not respond")
            assert result.value
            readback = ctypes.create_unicode_buffer(len(buf)+1)
            assert user.SendMessageTimeoutW(edit, 13, len(readback), ctypes.addressof(readback), 2, 2500, ctypes.byref(result))
            assert readback.value == str(path), "filename not accepted"
            assert user.PostMessageW(handle, 0x0111, 1, 0)
            return
        time.sleep(.075)
    raise RuntimeError("file dialog not found", [(k, t) for _,k,t in windows(proc.pid) if k=="#32770"])


def file_action(page, proc, selector, path, *, save=True):
    path = Path(path).resolve()
    assert path.is_relative_to(Path("target").resolve())
    if save:
        assert path.parent.name.startswith(("gui05-", "v05-", "gui06-", "v06-", "gui07-", "v07-", "gui08-", "v08-", "gui09-", "v09-", "gui10-", "v10-")) and not path.exists()
    else:
        assert path.is_file()
    with ThreadPoolExecutor(max_workers=1) as worker:
        future = worker.submit(complete_dialog, proc, path)
        page.locator(selector).click(timeout=12000)
        future.result(timeout=14)
    if save:
        end = time.monotonic() + 8
        while not (path.exists() and path.stat().st_size) and time.monotonic() < end:
            page.wait_for_timeout(50)
        assert path.exists() and path.stat().st_size, "save did not produce a file"
    page.wait_for_function("() => !!window.receive", timeout=8000)
    page.wait_for_timeout(150)
