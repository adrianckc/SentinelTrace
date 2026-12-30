"""SQLCipher migration, snapshot and query checks with large synthetic recordings."""
import argparse
from pathlib import Path
import secrets
import tempfile
from time import monotonic

from history_limits import run, bulk_pairing
from protection import call, opaque, sha


def check(exe, root, database, expected_sessions, queries):
    key=secrets.token_urlsafe(32)
    sealed=database.with_suffix(".secure.sqlite3")
    copy=database.with_suffix(".backup.secure.sqlite3")
    before=sha(database)
    start=monotonic()
    receipt=call(exe,"--db",database,"encrypt","--out",sealed,key=key,pipe=True)
    encrypted_at=monotonic()
    assert receipt["integrity"]=="ok" and receipt["sessions_verified"]==expected_sessions
    receipt=call(exe,"--db",sealed,"snapshot","--out",copy,key=key,pipe=True)
    copied_at=monotonic()
    assert receipt["integrity"]=="ok" and receipt["sessions_verified"]==expected_sessions
    assert sha(sealed)!=sha(copy)
    results=[call(exe,"--db",database,*query) for query in queries]
    for file in (sealed, copy):
        prior=sha(file)
        opaque(file, [key,"shared.test","host-2-49998.test","198.51.100.53"])
        assert call(exe,"--db",file,"verify",key=key,pipe=True)["sessions_verified"]==expected_sessions
        for query,result in zip(queries,results,strict=True):
            assert call(exe,"--db",file,*query,key=key,pipe=True)==result
        assert sha(file)==prior and file.parent==root
    assert sha(database)==before
    print("PASS",database.name,"sessions",expected_sessions,"bytes",sealed.stat().st_size,
          "migrate s",round(encrypted_at-start,3),"snapshot s",round(copied_at-encrypted_at,3),
          "full verification, first/last pages and immutable reads", flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("exe",type=Path)
    exe=parser.parse_args().exe.resolve()
    assert __debug__
    with tempfile.TemporaryDirectory(dir="target",prefix="v10-limits-") as work:
        root=Path(work).resolve()
        run(exe,root)
        check(exe,root,root/"history.sqlite3",4,[
            ("sessions",),("related","--kind","dns"),("search","--q","shared.TEST","--limit",200),
            ("search","--offset",149994),("search","--session",2,"--seq",49998)])
        database=bulk_pairing(exe,root)
        check(exe,root,database,2,[
            ("sessions",),("search","--pairing","matched","--limit",200),
            ("search","--pid",3200,"--category","packet","--offset",49997)])
