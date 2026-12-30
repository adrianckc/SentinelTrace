"""Read-only previous releases, temporary example histories and a new Windows CLI."""
import argparse
from pathlib import Path
import secrets
import subprocess
import tempfile

from protection import call, compare_query, opaque, sha


def verify_release(new, dist, version, root):
    label = f"SentinelTrace-v{version}" + ("-portable" if version == "0.9.0" else "") + "-win-x64"
    old = dist / label / "sentineltrace.exe"
    manifest = (dist / f"SHA256SUMS-v{version}.txt").read_text(encoding="utf-8-sig")
    hashes = {p: v for v, p in (line.split("  ", 1) for line in manifest.splitlines())}
    assert hashes[f"{label}/sentineltrace.exe"] == sha(old).hex().upper()
    assert subprocess.check_output([old,"--version"]).strip().decode() == f"sentineltrace {version}"

    legacy = root / (version + " 舊庫.sqlite3")
    target = root / (version + " 新庫.secure.sqlite3")
    key = secrets.token_urlsafe(32)
    for file in ("--demo", "Example.network.ndjson", "Example.pcapng"):
        call(old, "--db", legacy, "import", file, *([] if file == "--demo" else ["--host","demo"]))
    before = sha(legacy)
    assert call(old, "--db", legacy, "verify")["sessions_verified"] == 3
    made = call(new, "--db", legacy, "encrypt", "--out", target, key=key, pipe=True)
    assert made["sessions_verified"] == 3 and made["encrypted"] and made["copied"]
    opaque(target, [key])
    protected = sha(target)
    for cmd in [("sessions",), ("search","--category","alert"), ("search","--pairing","matched"),
                ("related","--kind","dns"), ("hunt","--sessions","1,2,3","--intel","Example-intel.json")]:
        current = compare_query(cmd, lambda: call(new, "--db", legacy, *cmd),
                                lambda: call(new, "--db", target, *cmd, key=key, pipe=True))
        if cmd[0]=="sessions":
            assert current["total"]==3
        if cmd[-1]=="matched":
            assert current["total"]==39
    dest = root / (version + ".pcapng")
    call(new, "--db", target, "export", 3, "--out", dest, key=key, pipe=True)
    assert sha(dest)==sha(Path("Example.pcapng"))
    assert sha(legacy)==before and sha(target)==protected
    print("PASS v"+version, "original and output unchanged on read, 3 sessions, 39 links, alerts, DNS, hunt and exact PCAPNG", flush=True)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe",type=Path)
    parser.add_argument("--releases",type=Path,required=True,help="Directory of original v0.6 through v0.9 distributions and SHA256SUMS files.")
    args=parser.parse_args()
    assert __debug__
    with tempfile.TemporaryDirectory(dir="target",prefix="v10-upgrade-") as work:
        for i in range(6,10):
            verify_release(args.exe.resolve(),args.releases.resolve(),f"0.{i}.0",Path(work).resolve())
