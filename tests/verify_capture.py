"""Check a real 3-exchange capture from packet_lab.py using independent Scapy decoding."""
import json
import sys
import tempfile
import subprocess
from pathlib import Path
from collections import Counter
from scapy.utils import RawPcapNgReader
from scapy.layers.inet import IP,TCP,UDP
from scapy.layers.dns import DNS
from packet_lab import QUERY,ANSWER

if not __debug__:
    raise RuntimeError("run without -O")
exe,pcap,port=sys.argv[1:]
port=int(port)
base=[exe,"--json","--dns-port",str(port)]
original=Path(pcap).read_bytes()
def analyze(path,*extra,stdin=None):
    cmd=base+["--read",str(path),*extra]
    return list(map(json.loads,subprocess.check_output(cmd,input=stdin).splitlines()))

rows=analyze(pcap)
stats=rows.pop()
assert stats["event"]=="packet_stats" and stats["undecoded"]==0
counts=Counter()
with RawPcapNgReader(pcap) as reader:
    for (buf,meta),r in zip(reader,rows,strict=True):
        assert meta.linktype==r["link"]==101
        assert (meta.tshigh<<32 | meta.tslow)*1_000_000//meta.tsresol==r["unix_us"]
        assert meta.wirelen==r["original"]==r["captured"]==len(buf)
        ip=IP(buf)
        assert ip.version==4 and ip.len==len(buf)
        proto="TCP" if TCP in ip else "UDP"
        seg=ip[TCP] if proto=="TCP" else ip[UDP]
        pkt=r["decoded"]
        assert pkt["protocol"]==proto
        assert pkt["source"]==f"{ip.src}:{seg.sport}"
        assert pkt["destination"]==f"{ip.dst}:{seg.dport}"
        assert port in (seg.sport,seg.dport)
        payload=bytes(seg.payload)
        assert len(payload)==pkt["payload_bytes"]
        if proto=="TCP":
            assert int(seg.flags)==pkt["tcp_flags"]
        counts[proto]+=1
        if not payload:
            assert pkt["dns"] is None
            continue
        if proto=="TCP":
            assert int.from_bytes(payload[:2],"big")==len(payload)-2
            payload=payload[2:]
        dns=DNS(payload)
        assert payload==(ANSWER if dns.qr else QUERY)
        assert dns.id==pkt["dns"]["id"]
        assert bool(dns.qr)==pkt["dns"]["response"]
        assert dns.qd[0].qname==b"sentinel.test." and pkt["dns"]["name"]=="sentinel.test"
        assert dns.qd[0].qtype==pkt["dns"]["qtype"]==1
        assert dns.ancount==pkt["dns"]["answers"]==dns.qr
        assert dns.rcode==pkt["dns"]["rcode"]==0
        if dns.qr:
            assert dns.an[0].rdata=="192.0.2.1"
        counts[proto+("_reply" if dns.qr else "_query")]+=1
assert all(counts[k]==3 for k in ["TCP_query","TCP_reply","UDP_query","UDP_reply"])
with tempfile.TemporaryDirectory() as work:
    copy=Path(work)/"roundtrip.pcapng"
    out=analyze("-", "--out",str(copy),stdin=original)
    assert out[:-1]==rows and out[-1]["saved"]==len(rows)
    assert copy.read_bytes()==original
    duplicate=subprocess.run(base+["--read",pcap,"--out",str(copy)],capture_output=True)
    assert duplicate.returncode==1 and copy.read_bytes()==original
    assert analyze(pcap,"--port","0")[0]["selected"]==0
    assert analyze(pcap,"--peer","192.0.2.2")[0]["selected"]==0
    bad=subprocess.run(base+["--read","-"],input=original[:-2],capture_output=True)
    assert bad.returncode==1
print("PASS Scapy cross-check and byte-exact replay",dict(counts))
