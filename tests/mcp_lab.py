"""Exercise the release executable through an actual MCP SDK and raw frames.
Only the embedded demo, temporary recordings, and optional test PID are used.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from webhook_lab import cli, receiver, check_record, live


async def evaluate(exe):
    params=StdioServerParameters(command=str(exe),args=["--mcp","--demo"])
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            init=await session.initialize()
            assert init.serverInfo.name=="sentineltrace" and init.serverInfo.version=="1.1.0"
            tools=(await session.list_tools()).tools
            assert len(tools)==7 and all(t.annotations.readOnlyHint and not t.annotations.openWorldHint
                                        and not t.annotations.destructiveHint for t in tools)
            assert not init.capabilities.resources and not init.capabilities.prompts
            async def call(name, **args):
                r=await session.call_tool("sentineltrace_"+name,args)
                assert not r.isError and len(r.content)==1
                assert json.loads(r.content[0].text)==r.structuredContent
                return r.structuredContent
            sessions=(await call("list_sessions"))["items"]
            ids=[r["id"] for r in sessions]
            assert len(ids)==3
            assert (await call("list_sessions",offset=1,limit=1))["items"]==sessions[1:2]
            assert all(not r["inspected"] for r in sessions)
            assert not (await call("inspect_profile",session=ids[0]))["available"]
            alerts=(await call("search_events",category="alert",disposition="active"))["items"]
            alerts.sort(key=lambda r:r["score"],reverse=True)
            assert len(alerts)==3 and alerts[0]["rule"]==alerts[1]["rule"]
            assert (await call("search_events",category="alert",min_score=80))["items"]==alerts[:1]
            rules={r["rule_id"]:r for r in (await call("list_rules"))["items"]}
            evidence=[]
            for a in alerts:
                e=await call("alert_evidence",session=a["sid"],pos=a["pos"])
                assert e["verified"] and e["alert"]["rule_id"]==a["rule"]
                seq={r["sequence"] for r in e["evidence"]}
                assert seq==set(e["alert"]["evidence_sequences"]+[e["alert"]["actor_sequence"],e["alert"]["trigger_sequence"]])
                evidence.append(e)
            actor=next(r for r in evidence[-1]["evidence"] if r["sequence"]==evidence[-1]["alert"]["actor_sequence"])
            script=next(e["alert"] for e in evidence if "handoff.py" in e["alert"]["target"])
            same=set(evidence[0]["alert"]["evidence_sequences"]) & set(evidence[1]["alert"]["evidence_sequences"])
            packets=await call("search_events",category="packet",pairing="matched",limit=1)
            assert packets["total"]==39
            newest=packets["items"][0]
            peer=(await call("search_events",session=newest["peer_sid"],seq=newest["peer_seq"]))["items"][0]
            assert peer["image"]==newest["peer_image"]
            dns=(await call("related",sessions=[newest["sid"],newest["peer_sid"]],kind="dns"))["items"]
            endpoint=await call("related",sessions=ids,kind="endpoint")
            hunt=await call("hunt",sessions=ids)
            assert hunt["total_hits"]==59 and not hunt["stats"]["undecoded_packets"]
            answers=[sum(r["events"] for r in sessions), rules[alerts[0]["rule"]]["technique_id"],
                     script["trigger_sequence"], actor["pid"],len(same),peer["image"],dns[0]["value"],
                     max(r["hits"] for r in endpoint["items"]), max(g["count"] for g in hunt["items"] if g["kind"]!="sigma"),
                     hunt["stats"]["unknown_evaluations"]]
            expected=ElementTree.parse(Path(__file__).with_name("mcp-evaluation.xml")).findall("qa_pair/answer")
            assert len(expected)==10 and list(map(str,answers))==[e.text for e in expected],answers
            print("PASS Python MCP",init.protocolVersion,"7 read-only tools, 10/10 deterministic demo answers (no model used)")


def raw(exe,args,frames):
    def encode(obj):
        return (obj if isinstance(obj,bytes) else json.dumps(obj).encode())+b"\n"
    p=subprocess.run([exe,"--mcp",*map(str,args)],input=b"".join(map(encode,frames)),capture_output=True,timeout=30)
    assert p.returncode==0 and not p.stderr, (p.returncode,p.stderr[:250])
    out=[json.loads(v) for v in p.stdout.splitlines()]
    assert all(r["jsonrpc"]=="2.0" for r in out)
    return out


def req(method, idx=1, **params):
    meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28",
          "io.modelcontextprotocol/clientInfo":{"name":"local-test","version":"1"},
          "io.modelcontextprotocol/clientCapabilities":{}}
    return {"id":idx,"jsonrpc":"2.0","method":method,"params":{"_meta":meta,**params}}


def tool(name, **args):
    return req("tools/call",name="sentineltrace_"+name,arguments=args)


def projected(reply):
    result=reply["result"]
    assert not result["isError"] and result["resultType"]=="complete"
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"]=="sentineltrace"
    return result["structuredContent"]


def protocol(exe):
    bad=req("server/discover")
    bad["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"]="1900-01-01"
    out=raw(exe,["--demo"],[
        b"{",b"[]",b"x"*524288,b'{"jsonrpc":"2.0","method":"notifications/initialized"}',
        bad,req("server/discover",idx="discovery"),req("tools/list"),tool("list_sessions"),
        tool("search_events",path="PRIVATE_TEST"),tool("list_sessions",limit=999),
        tool("related",sessions=[2,2]),tool("send_webhook"),req("resources/read"),req("ping")])
    assert len(out)==13
    assert [r["error"]["code"] for r in out[:4]]==[-32700,-32600,-32600,-32022]
    assert out[4]["id"]=="discovery" and out[4]["result"]["supportedVersions"][0]=="2026-07-28"
    assert len(out[5]["result"]["tools"])==7 and projected(out[6])["total"]==3
    assert [r["error"]["code"] for r in out[7:-1]]==[-32602]*4+[-32601]
    assert out[-1]["result"]["resultType"]=="complete" and "PRIVATE_TEST" not in str(out)
    print("PASS direct modern discovery and calls, oversized frame recovery, unadvertised operations rejected")


def scope(exe, root):
    db=root/"PRIVATE_TEST.sqlite3"
    for src in ["--demo","Example.network.ndjson","Example.pcapng"]:
        cli(exe,"--db",db,"import",src,*([] if src=="--demo" else ["--host","PRIVATE_TEST"]))
    before=db.read_bytes()
    args=["--db",db,"--sessions","3"]
    out=raw(exe,args,[req("tools/list"),tool("list_sessions"),tool("search_events",category="packet"),
            tool("search_events",pid=3200),tool("search_events",q="sample-client"),tool("search_events",session=2),
            tool("related",sessions=[1,2]),tool("hunt",sessions=[3]),tool("alert_evidence",session=1,pos=66)])
    assert len(out[0]["result"]["tools"])==6
    assert projected(out[1])["total"]==1 and projected(out[2])["total"]==39 and projected(out[3])["total"]==0
    assert all(out[i]["result"]["isError"] for i in (5,6,8))
    assert all(out[i]["error"]["code"]==-32602 for i in (4,7))
    for text in ["PRIVATE_TEST","192.0.2.", "198.51.100.", "sample-client","Example.pcapng"]:
        assert text not in json.dumps(out),text
    # The discovery text describes peer_pid by name. Check every actual
    # projection for joined fields, including the duplicated text response.
    for field in ("peer_pid","peer_seq","peer_sid","peer_event","peer_image","method","delta_us"):
        assert field not in json.dumps(out[1:]),field
    assert projected(raw(exe,[*args,"--details"],[tool("search_events",q="sample-client")])[0])["total"]==0
    wide=["--db",db,"--sessions","2,3","--details","--intel","Example-intel.json"]
    out=raw(exe,wide,[tool("search_events",session=3,pid=3200,q="sample-client"),tool("hunt",sessions=[1,2]),tool("hunt",sessions=[2,3])])
    assert projected(out[0])["total"]==39 and out[1]["result"]["isError"]
    assert projected(out[2])["total_hits"]==54
    assert db.read_bytes()==before and not list(root.glob("*.sqlite3-*"))
    for bad in [[],["--db",db,"--sessions","1,1"],["--db",db,"--sessions","4"],["--demo","--details"],["--db",root/"absent"]]:
        p=subprocess.run([exe,"--mcp",*map(str,bad)],capture_output=True,input=b"",timeout=10)
        assert p.returncode and not p.stdout
    assert not (root/"absent").exists()
    broken=root/"corrupted.sqlite3"
    shutil.copyfile(db,broken)
    with sqlite3.connect(broken) as connection:
        connection.execute("UPDATE records SET body=body||' ' WHERE sid=1 AND pos=1")
    connection.close()
    errors=raw(exe,["--db",broken,"--intel","Example-intel.json"],[tool("alert_evidence",session=1,pos=66),tool("hunt",sessions=[1,2]),tool("inspect_profile",session=1)])
    assert all(r["result"]["isError"] for r in errors)
    cli(exe,"--webhook","preview","--db",broken,"--sessions","1,2",fail=True)
    assert cli(exe,"--db",db,"verify")["integrity"]=="ok" and db.read_bytes()==before
    print("PASS database byte-identical, scope enforced before joins and filters, file paths and indicators omitted, corrupted originals rejected")
    return db


def archive_hook(exe,db):
    args=("--db",db,"--sessions","1,2,3","--intel","Example-intel.json")
    preview=cli(exe,"--webhook","preview",*args)
    d=preview["data"]
    assert [d[k] for k in ["sessions","events","ioc_hits","sigma_hits","unknown_evaluations","packets"]]==[3,114,51,8,15,39]
    with receiver() as (base,records):
        key=secrets.token_hex(24)
        cli(exe,"--webhook","send",*args,url=base+"/PRIVATE_TEST",secret=key)
        assert len(records)==1 and check_record(records[0],key.encode())==preview
    print("PASS aggregate of 3 verified sessions, identical signed loopback body")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("exe",type=Path)
    p.add_argument("--live",action="store_true")
    args=p.parse_args()
    assert __debug__
    exe=args.exe.resolve()
    asyncio.run(evaluate(exe))
    protocol(exe)
    with tempfile.TemporaryDirectory(dir="target",prefix="mcp09-") as temp:
        root=Path(temp)
        db=scope(exe,root)
        archive_hook(exe,db)
        if args.live:
            real=live(exe,root)
            base=["--db",real,"--sessions","2"]
            query=[tool("inspect_profile",session=2)]
            safe=projected(raw(exe,base,query)[0])
            full=projected(raw(exe,[*base,"--details"],query)[0])
            assert safe["available"] and safe["verified"] and "sha256" not in safe and "path" not in safe
            assert full["sha256"]==hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
            print("PASS real stored image profile and explicit hash disclosure verified independently")

if __name__=="__main__":
    main()
