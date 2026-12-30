"""Bounded Windows smoke test. Only loopback traffic, no saved process logs."""
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time

HOSTS = [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]


def endpoint(addr):
    host, port = addr[:2]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def child():
    listeners, bindings, accepted = [], [], []
    for family, host in HOSTS:
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.settimeout(8)
        listener.bind((host, 0))
        listener.listen(1)
        listeners.append(listener)
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.bind((host, 0))
        bindings.append(udp)
    print(json.dumps([[s.getsockname()[1] for s in group]
                      for group in (listeners, bindings)]), flush=True)
    for listener in listeners:
        accepted.append(listener.accept()[0])
    sys.stdin.buffer.read(1)


def pump(stdout, lines):
    for line in stdout:
        lines.put(json.loads(line))
    lines.put(None)


def live(exe):
    name = Path(sys.executable).name
    args = [exe, "--json", "--changes-only", "--name", name,
            "--samples", "41", "--interval-ms", "100"]
    monitor = subprocess.Popen(args, stdout=subprocess.PIPE)
    server = None
    clients = []
    lines = queue.Queue()
    reader = threading.Thread(target=pump, args=(monitor.stdout, lines), daemon=True)
    reader.start()
    try:
        baseline = lines.get(timeout=6)
        assert baseline and baseline["event"] == "baseline"
        server = subprocess.Popen([sys.executable, __file__, "--child"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        tcp_ports, udp_ports = json.loads(server.stdout.readline())
        expected = set()
        for (family, host), tcp, udp in zip(HOSTS, tcp_ports, udp_ports, strict=True):
            client = socket.socket(family, socket.SOCK_STREAM)
            clients.append(client)
            client.settimeout(2)
            client.connect((host, tcp))
            local = endpoint((host, tcp))
            peer = endpoint(client.getsockname())
            expected.update({("TCP", local, None, "LISTEN"),
                             ("TCP", local, peer, "ESTABLISHED"),
                             ("UDP", endpoint((host, udp)), None, "BOUND")})
        ready = time.perf_counter()
        seen, changed, gone = set(), set(), set()
        process, ended, latency = None, False, None
        close_sent = False
        while True:
            event = lines.get(timeout=6)
            if event is None:
                break
            kind = event["event"]
            p = event.get("process") or event.get("owner")
            if not p or p["pid"] != server.pid:
                continue
            assert p["name"].lower() == name.lower() and p["birth"]
            assert p["parent_pid"] == os.getpid()
            if kind == "process_seen":
                process = p
            assert process == p, "owner changed during test"
            if kind == "process_gone":
                ended = True
            if kind.startswith("socket_"):
                assert event["owner_status"] == "matched"
                assert event["pid"] == server.pid and event["owner_birth"] == p["birth"]
                item = (event["protocol"], event["local"], event["remote"], event["state"])
                if kind == "socket_seen":
                    seen.add(item)
                elif kind == "socket_changed":
                    if item[3] == "CLOSE_WAIT" and event["previous"]["state"] == "ESTABLISHED":
                        changed.add(item[:3])
                elif kind == "socket_gone":
                    gone.add(item[:3])
            if latency is None and expected <= seen:
                latency = round((time.perf_counter() - ready) * 1000, 1)
                # Independently check the foreground CLI and PID filter.
                view = subprocess.check_output([exe, "--pid", str(server.pid), "--once"],
                                               encoding="utf8", timeout=3)
                assert all(item[1] in view for item in expected) and name.lower() in view.lower()
                for client in clients:
                    client.shutdown(socket.SHUT_WR)
            if len(changed) == 2 and not close_sent:
                server.stdin.close()
                close_sent = True
        assert monitor.wait(timeout=3) == 0
        assert server.wait(timeout=3) == 0
        assert expected <= seen, f"missing loopback endpoints: {expected - seen}"
        assert {x[:3] for x in expected if x[3] == "ESTABLISHED"} == changed
        assert {x[:3] for x in expected} <= gone
        assert process and ended
        print(json.dumps(dict(result="PASS", samples=41, interval_ms=100,
                              identity=process["birth"].split(":")[0] if ":" in process["birth"] else "time",
                              process_seen=True, process_gone=True, endpoint_matches=6,
                              tcp_close_wait=2, endpoint_removals=6,
                              observed_after_connect_ms=latency)))
    finally:
        for client in clients:
            client.close()
        for proc in (server, monitor):
            if proc and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    if sys.argv[1:] == ["--child"]:
        child()
    else:
        live(sys.argv[1] if len(sys.argv) > 1 else "target/release/sentineltrace.exe")
