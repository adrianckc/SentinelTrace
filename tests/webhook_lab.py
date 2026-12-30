"""Isolated, in-process loopback receiver. No credentials or outside network."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
from threading import Thread
import time

URL = "SENTINELTRACE_WEBHOOK_URL"
SECRET = "SENTINELTRACE_WEBHOOK_SECRET"


def cli(exe, *args, url=None, secret=None, fail=False):
    env = os.environ.copy()
    for key in [URL, SECRET]:
        env.pop(key, None)
    if url is not None:
        env[URL] = url
    if secret is not None:
        env[SECRET] = secret
    p = subprocess.run([exe, *map(str, args)], capture_output=True, env=env, timeout=40)
    for sensitive in [secret, url, "PRIVATE_TEST", "PRIVATE_RESPONSE"]:
        if sensitive:
            assert sensitive.encode() not in p.stdout + p.stderr, "secret or response reflected"
    if fail:
        assert p.returncode and not p.stdout, p.returncode
        return p.stderr.decode("utf-8")
    assert not p.returncode and not p.stderr, (p.returncode, p.stderr[:240])
    return json.loads(p.stdout)


class Receiver(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Windows may complete the TLS handshake and then reject the
            # untrusted chain before sending request headers.
            if not isinstance(self.connection, ssl.SSLSocket):
                raise

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.records.append(("GET", self.path, {}, b""))
        self.send_error(405)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        assert 1 <= length < 16384
        data = self.rfile.read(length)
        self.server.records.append(("POST", self.path, self.headers, data))
        if self.path.startswith("/slow"):
            time.sleep(6.5)
            return
        code = 307 if self.path.startswith("/redirect") else 503 if self.path.startswith("/fail") else 202
        self.send_response(code)
        if code == 307:
            self.send_header("Location", "/must-not-follow")
        self.end_headers()
        try:
            self.wfile.write(b"PRIVATE_RESPONSE")
        except (BrokenPipeError, ConnectionResetError):
            pass


@contextmanager
def receiver(tls=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        server.records = []
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield ("https" if tls else "http") + "://127.0.0.1:" + str(server.server_port), server.records
        finally:
            server.shutdown()
            thread.join(3)


def check_record(rec, key=None):
    method, path, hdr, data = rec
    assert method == "POST" and hdr["Content-Type"] == "application/json"
    assert "PRIVATE_TEST" in path and b"PRIVATE_TEST" not in data
    mid, ts = hdr["webhook-id"], hdr["webhook-timestamp"]
    assert re.fullmatch("msg_[0-9a-f]{32}", mid) and abs(int(ts) - time.time()) < 60
    if key:
        mac = hmac.digest(key, f"{mid}.{ts}.".encode() + data, "sha256")
        assert hmac.compare_digest(hdr["webhook-signature"], "v1," + base64.b64encode(mac).decode())
    else:
        assert hdr.get("webhook-signature") is None
    obj = json.loads(data)
    from jsonschema import Draft202012Validator
    schema = json.loads(Path("Webhook.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(obj)
    assert obj["schema"] == "sentineltrace.webhook.v1"
    assert set(obj) == {"schema", "type", "data"}
    if obj["type"] == "sentineltrace.test":
        assert obj["data"] == {"synthetic": True}
    else:
        assert obj["type"] == "sentineltrace.summary"
        d = obj["data"]
        assert set(d) == set("sessions events packets alerts active suppressed peak_score active_by_rule intel_applied ioc_hits sigma_hits unknown_evaluations source_limited".split())
        assert all(type(v) in (int, bool) for k,v in d.items() if k != "active_by_rule")
        assert all(re.fullmatch("ST-00[1-7]", k) and type(v) is int for k,v in d["active_by_rule"].items())
    return obj


def untrusted(root):
    # Generate an ephemeral certificate for the test listener only. Never
    # install a CA or change TLS verification in the sending application.
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(hours=1))
            .not_valid_after(now+timedelta(days=1)).add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = root / "ephemeral.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    pem.unlink()
    return ctx


def transport(exe, root):
    key = secrets.token_bytes(32)
    secret = "whsec_" + base64.b64encode(key).decode()
    run = lambda *a, **kw: cli(exe, "--webhook", *a, **kw)
    with receiver() as (base, records):
        target = base + "/hook/PRIVATE_TEST?key=PRIVATE_TEST"
        args = ["--demo", "--intel", "Example-intel.json"]
        preview = run("preview", *args, url=target, secret=secret)
        d = preview["data"]
        assert [d[k] for k in ("events","alerts","ioc_hits","sigma_hits","peak_score")] == [64,3,3,2,80]
        assert d["active_by_rule"] == {"ST-003":2,"ST-007":1}
        assert run("preview", "--scan", "Example.ndjson", *args[1:]) == preview
        assert run("preview", "--scan", "Example.pcapng")["data"]["packets"] == 39
        for bad in [None, "http://localhost:55", "http://192.0.2.1", "https://user@127.0.0.1", target+"#a"]:
            run("test",url=bad,fail=True)
        for bad in [["test","--demo"],["send"],["send","--demo","--scan","Example.ndjson"],
                    ["send","--db","missing"],["preview","--demo","--dns-port","53"]]:
            run(*bad,url=target,fail=True)
        run("test",url=target,secret="bad",fail=True)
        assert not records
        test = run("test",url=target)
        assert not test["signed"] and test["status"] == 202
        assert check_record(records[0])["type"] == "sentineltrace.test"
        sent = run("send", *args, url=target, secret=secret)
        assert sent["signed"] and sent["status"] == 202 and sent["id"] == records[1][2]["webhook-id"]
        assert check_record(records[1],key)==preview
        for path, status in [("redirect","307"), ("fail","503")]:
            assert status in run("test",url=base+"/"+path+"/PRIVATE_TEST",secret=secret,fail=True)
            check_record(records[-1], key)
        before = time.monotonic()
        run("test",url=base+"/slow/PRIVATE_TEST",secret=secret,fail=True)
        elapsed = time.monotonic() - before
        assert 3 <= elapsed < 10, elapsed
        assert len(records) == len(set(r[2]["webhook-id"] for r in records)) == 5
        assert not any("must-not-follow" in r[1] for r in records)
    with receiver(untrusted(root)) as (base, records):
        run("test",url=base+"/PRIVATE_TEST",secret=secret,fail=True)
        assert not records
    print("PASS aggregate preview, HMAC, unique IDs, 202, 307, 503, timeout, unsigned, no retry, untrusted TLS rejected")


def live(exe,root):
    # Read only the test interpreter's on-disk image and this process's events.
    db=root/"observed.sqlite3"
    pack=root/"hash.json"
    file_hash=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    item=json.loads(Path("Example-intel.json").read_bytes())
    indicator=next(i for i in item["indicators"] if i["kind"]=="sha256")
    indicator["value"]=file_hash
    item.update(indicators=[indicator],rules=[])
    pack.write_text(json.dumps(item),encoding="utf-8")
    prefix=("--db",db,"observe",os.getpid(),"--seconds","2")
    with receiver() as (base,records):
        url=base+"/PRIVATE_TEST"
        secret=secrets.token_hex(16)
        args=dict(url=url,secret=secret)
        cli(exe,*prefix,"--notify","matches",fail=True)
        assert not db.exists()
        first=cli(exe,*prefix,"--notify","matches",**args)
        assert first["webhook"]["skipped"] and not records
        second=cli(exe,*prefix,"--notify","matches","--intel",pack,**args)
        assert second["webhook"]["ok"] and len(records)==1
        data=check_record(records[0],secret.encode())
        assert data["data"]["ioc_hits"]==1 and data["data"]["events"]>0
        assert data==cli(exe,"--webhook","preview","--db",db,"--sessions","2","--intel",pack)
        last=cli(exe,*prefix,"--notify","always",url=base+"/fail/PRIVATE_TEST")
        assert last["webhook"]["ok"] is False and "503" in last["webhook"]["error"]
        assert len(records)==2
        assert cli(exe,"--db",db,"sessions")["total"]==3
        assert cli(exe,"--db",db,"verify")["integrity"]=="ok"
    print("PASS scoped live Windows PID, local image IOC, match/no match, committed archive survives notification failure")
    return db


if __name__=="__main__":
    import argparse, tempfile
    parser=argparse.ArgumentParser()
    parser.add_argument("exe",type=Path)
    parser.add_argument("--live",action="store_true")
    args=parser.parse_args()
    assert __debug__
    with tempfile.TemporaryDirectory(dir="target",prefix="hook09-") as temp:
        transport(args.exe.resolve(),Path(temp))
        if args.live:
            live(args.exe.resolve(),Path(temp))
