"""Local-only, real ETW integration test, no remote DNS requests."""
import os, sys, subprocess, socket, json, time

def run(exe):
    proc = subprocess.Popen([exe,"--pid",str(os.getpid()),"--json","--changes-only",
                             "--interval-ms","2000","--samples","3","--etw"],
                            stdout=subprocess.PIPE)
    first = proc.stdout.readline()
    if not first:
        raise RuntimeError("ETW start failed")
    assert json.loads(first)["event"]=="baseline"
    start = time.monotonic()
    ports=set()
    udp=set()
    for family,host in [(socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")]:
        with socket.socket(family) as server:
            server.bind((host,0))
            server.listen()
            for _ in range(5):
                with socket.socket(family) as client:
                    client.settimeout(1)
                    client.connect(server.getsockname())
                    peer,_=server.accept()
                    ports.add((client.getsockname()[1],server.getsockname()[1]))
                    peer.close()
        with socket.socket(family,socket.SOCK_DGRAM) as s, socket.socket(family,socket.SOCK_DGRAM) as c:
            s.settimeout(1)
            s.bind((host,0))
            c.bind((host,0))
            c.sendto(b"sentineltrace",s.getsockname())
            assert s.recv(128)==b"sentineltrace"
            udp.add((c.getsockname()[1],s.getsockname()[1]))
    elapsed=round((time.monotonic()-start)*1000,2)
    socket.getaddrinfo("localhost",None)
    data,_=proc.communicate(timeout=12)
    rows=list(map(json.loads,data.splitlines()))
    counts={k:sum(e["event"]==k for e in rows) for k in sorted(set(e["event"] for e in rows))}
    print("elapsed_ms",elapsed,"events",counts,flush=True)
    assert proc.returncode==0 and rows[-1]['event']=='etw_stats'
    assert not any(rows[-1][k] for k in ("buffers_lost","events_lost","queue_dropped"))
    assert all(e["pid"]==os.getpid() for e in rows if e["event"].startswith("etw_") and e["event"]!="etw_stats")
    for k in ("etw_dns_query","etw_dns_result"):
        assert any(e["event"]==k and e["query"].lower()=="localhost" and e["qtype"] in (1,28) for e in rows)
    assert elapsed<1500
    def pairs(event):
        return {(int(e["local"].rsplit(":",1)[1]),int(e["remote"].rsplit(":",1)[1]))
                for e in rows if e["event"]==event and e["pid"]==os.getpid() and not e.get("status")}
    assert ports<=pairs("etw_tcp_connect")
    assert {(b,a) for a,b in ports}<=pairs("etw_tcp_accept")
    assert ports<=pairs("etw_tcp_disconnect")
    assert udp<=pairs("etw_udp_send")
    assert {(b,a) for a,b in udp}<=pairs("etw_udp_receive")
    assert not any(e.get("state")=="ESTABLISHED" for e in rows)
    print("PASS short-lived TCP 10/10, UDP 2/2, zero ESTABLISHED snapshots")

if __name__=="__main__":
    run(sys.argv[1])
