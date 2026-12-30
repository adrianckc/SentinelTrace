"""Produce an entirely synthetic, deterministic offline teaching file.

Use fixed documentation addresses and the same in-memory DNS examples as
packet_lab. No capture, socket, network transmission or machine data.
"""
from pathlib import Path
from struct import pack

from scapy.layers.inet import IP,TCP,UDP
from packet_lab import ANSWER, QUERY, TCP_ANSWER, TCP_QUERY


def make_demo():
    client, resolver="192.0.2.10","198.51.100.53"
    epoch=1_798_509_600_000_000
    out=bytearray(pack("<7I",0x0a0d0d0a,28,0x1a2b3c4d,1,0xffffffff,0xffffffff,28))
    out.extend(pack("<5I",1,20,101,4*1024*1024,20))
    frame=0

    def add(reply,segment):
        nonlocal frame
        frame+=1
        source,dest=(resolver,client) if reply else (client,resolver)
        b=bytes(IP(src=source,dst=dest,id=frame)/segment)
        t=epoch+frame*7500+(frame//13)*100_000
        length=len(b)
        size=32+length+(-length)%4
        out.extend(pack("<7I",6,size,0,t>>32,t&0xffffffff,length,length))
        out.extend(b)
        out.extend(b"\x00"*((-length)%4))
        out.extend(pack("<I",size))

    for i in range(3):
        u=52010+i
        add(False,UDP(sport=u,dport=53)/QUERY)
        add(True,UDP(sport=53,dport=u)/ANSWER)
        client_port=51010+i
        c,s=1000+i*1000,20000+i*1000

        def tcp(reply,flags,seq,ack,data=b""):
            src,dst=(53,client_port) if reply else (client_port,53)
            seg=TCP(sport=src,dport=dst,seq=seq,ack=ack,flags=flags)
            add(reply,seg/data if data else seg)

        tcp(False,"S",c,0)
        c+=1
        tcp(True,"SA",s,c)
        s+=1
        tcp(False,"A",c,s)
        tcp(False,"PA",c,s,TCP_QUERY)
        c+=len(TCP_QUERY)
        tcp(True,"A",s,c)
        tcp(True,"PA",s,c,TCP_ANSWER)
        s+=len(TCP_ANSWER)
        tcp(False,"A",c,s)
        tcp(False,"FA",c,s)
        c+=1
        tcp(True,"A",s,c)
        tcp(True,"FA",s,c)
        s+=1
        tcp(False,"A",c,s)
    return bytes(out)


if __name__=="__main__":
    dest=Path("Example.pcapng")
    data=make_demo()
    if dest.exists():
        if data!=dest.read_bytes():
            raise RuntimeError("Existing example differs, file not replaced")
    else:
        with dest.open("xb") as file:
            file.write(data)
    print("PASS offline synthetic packet example",len(data),"bytes")
