"""Test traffic fixture. Only talks to this host's WSL2 NAT peer."""
import sys
import os
import subprocess
import socket
import ipaddress
import time
import struct
import json

QUERY = bytes.fromhex("321001000001000000000000") + b"\x08sentinel\x04test\x00\x00\x01\x00\x01"
ANSWER = bytes.fromhex("321081800001000100000000") + QUERY[12:] + bytes.fromhex("c00c000100010000003c0004c0000201")
TCP_QUERY = struct.pack("!H",len(QUERY))+QUERY
TCP_ANSWER = struct.pack("!H",len(ANSWER))+ANSWER

def exact(s,n):
    out=b""
    while len(out)<n:
        block=s.recv(n-len(out))
        if not block:
            raise EOFError()
        out+=block
    return out

def peer(host,guest,port):
    import signal
    signal.alarm(12)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u,socket.socket() as t:
        t.bind((guest,port))
        t.listen(1)
        u.bind((guest,port))
        print("ready",flush=True)
        for _ in range(3):
            payload,addr=u.recvfrom(512)
            assert addr[0]==host and payload==QUERY
            u.sendto(ANSWER,addr)
            client,addr=t.accept()
            with client:
                assert addr[0]==host and exact(client,len(TCP_QUERY))==TCP_QUERY
                client.sendall(TCP_ANSWER)

def test(distro,host,guest,port,exe):
    prefix=["wsl.exe","--distribution",distro,"--exec"]
    info=json.loads(subprocess.check_output(prefix+["ip","-j","-4","addr","show","dev","eth0"]))
    assert guest in [a["local"] for a in info[0]["addr_info"]]
    assert ipaddress.ip_address(guest).is_private
    routes=json.loads(subprocess.check_output(prefix+["ip","-j","-4","route","show","default"]))
    assert routes[0]["gateway"]==host
    from pathlib import Path
    lab=subprocess.Popen(prefix+["python3","-u","-","peer",host,guest,str(port)],
                         stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    lab.stdin.write(Path(__file__).read_bytes())
    lab.stdin.close()
    assert lab.stdout.readline().strip()==b"ready"
    monitor=subprocess.Popen([exe,"--etw","--pid",str(os.getpid()),"--samples","13",
                              "--interval-ms","200","--json","--changes-only"],stdout=subprocess.PIPE)
    assert json.loads(monitor.stdout.readline())["event"]=="baseline"
    tcp_ports=set()
    udp_ports=set()
    for _ in range(3):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u, socket.socket() as t:
            t.settimeout(2)
            u.settimeout(2)
            u.bind((host,0))
            u.connect((guest,port))
            udp_ports.add(u.getsockname()[1])
            u.send(QUERY)
            assert u.recv(512)==ANSWER
            t.bind((host,0))
            t.connect((guest,port))
            tcp_ports.add(t.getsockname()[1])
            t.sendall(TCP_QUERY)
            assert exact(t,len(TCP_ANSWER))==TCP_ANSWER
        time.sleep(0.15)
    assert lab.wait(timeout=5)==0
    out,_=monitor.communicate(timeout=8)
    assert monitor.returncode==0
    records=list(map(json.loads,out.splitlines()))
    def local_ports(kind):
        return {int(r['local'].split(':')[-1]) for r in records if r['event']==kind and
                r['pid']==os.getpid() and r['remote']==f"{guest}:{port}"}
    assert tcp_ports==local_ports('etw_tcp_connect')
    assert udp_ports==local_ports('etw_udp_send')
    print("PASS Windows to local WSL peer: 3 TCP + 3 UDP DNS requests/replies, ETW PID and ports verified")

if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("requires Python assertions")
    if sys.argv[1]=="peer":
        peer(sys.argv[2],sys.argv[3],int(sys.argv[4]))
    else:
        test(sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5])
