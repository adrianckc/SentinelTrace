"""An isolated Codex app-server. No account, prompt, model turn or external MCP.
Supply --installed to check and copy only the exact SentinelTrace registration.
"""
import argparse,json,os,time,queue,subprocess,tempfile,threading,tomllib
from contextlib import contextmanager
from pathlib import Path

def config(exe,installed=False):
    command=str(exe.resolve())
    args=["--mcp","--desktop"]
    if installed:
        path=Path(os.environ.get("CODEX_HOME") or Path.home()/".codex")/"config.toml"
        section=tomllib.loads(path.read_text("utf-8-sig"))["mcp_servers"]["sentineltrace"]
        assert set(section)=={"command","args"} and section=={"command":command,"args":args}
        command,args=section["command"],section["args"]
    return "[mcp_servers.sentineltrace]\ncommand = "+json.dumps(command,ensure_ascii=False)+"\nargs = "+json.dumps(args)+"\n"

@contextmanager
def client(codex,exe,installed=False):
    assert __debug__ and exe.is_file()
    with tempfile.TemporaryDirectory(prefix="v10-codex-",dir=Path("target").resolve()) as d:
        root=Path(d)
        env={k:v for k,v in os.environ.items() if not k.upper().startswith(("CODEX_","OPENAI_","CHATGPT_","SENTINELTRACE_"))}
        env.update(CODEX_HOME=str(root),OPENAI_BASE_URL="http://127.0.0.1:1/v1")
        (root/"config.toml").write_text("check_for_update_on_startup=false\n[analytics]\nenabled=false\n"+config(exe,installed),encoding="utf8")
        proc=subprocess.Popen([str(codex),"app-server","--listen","stdio://"],env=env,cwd=root,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        q=queue.Queue()
        def receive():
            for row in proc.stdout:
                q.put(json.loads(row))
            q.put(None)
        runner=threading.Thread(target=receive,daemon=True)
        runner.start()
        seq=0
        tid=None
        def request(method,params,notice=False):
            nonlocal seq
            seq+=1
            req={"jsonrpc":"2.0","method":method,"params":params}
            if not notice:req["id"]=seq
            proc.stdin.write(json.dumps(req).encode()+b"\n")
            proc.stdin.flush()
            if notice:return
            while True:
                r=q.get(timeout=40)
                assert r is not None, ("unexpected Codex exit",proc.poll(),method)
                if r.get("id")==seq and "method" not in r:
                    if "error" in r:
                        raise RuntimeError(method,r["error"].get("code"),str(r["error"].get("message",""))[:160])
                    return r["result"]
        try:
            request("initialize",{"clientInfo":{"name":"sentineltrace_test","title":"Local acceptance","version":"1.0.0"},
                                   "capabilities":{"experimentalApi":True}})
            request("initialized",{},True)
            info=request("thread/start",{"ephemeral":True,"cwd":str(root),"approvalPolicy":"never","sandbox":"read-only"})
            tid=info["thread"]["id"]
            assert info["thread"]["ephemeral"]
            deadline=time.monotonic()+25
            while True:
                listing=request("mcpServerStatus/list",{"serverName":"sentineltrace","threadId":tid,"detail":"toolsAndAuthOnly"})
                found=next(item for item in listing["data"] if item["name"]=="sentineltrace")
                tools=found["tools"]
                if tools or found.get("toolsError") or time.monotonic()>deadline:break
                time.sleep(.25)
            assert len(tools)==7 and all(k.startswith("sentineltrace_") for k in tools), (len(tools),found.get("status"),found.get("connectionStatus"),str(found.get("toolsError"))[:280])
            assert all(t["annotations"]["readOnlyHint"] and not t["annotations"]["destructiveHint"] for t in tools.values())
            def tool(name,fail=False,**kwargs):
                result=request("mcpServer/tool/call",{"threadId":tid,"server":"sentineltrace","tool":"sentineltrace_"+name,"arguments":kwargs})
                assert bool(result.get("isError")) is fail,(name,sorted(result))
                if fail:return
                data=json.loads(result["content"][0]["text"])
                assert result.get("structuredContent",data)==data
                return data
            yield tool
        finally:
            if tid and proc.poll() is None:
                request("thread/unsubscribe",{"threadId":tid})
            proc.stdin.close()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=4)
                raise
            runner.join(timeout=15)
            assert not runner.is_alive()

def check(codex,exe,installed):
    with client(codex,exe,installed) as tool:
        inactive=tool("list_sessions")
        assert inactive["source"]=="desktop" and not inactive["sharing"] and inactive["total"]==0
        assert tool("list_rules")["total"]==7
        demo=tool("list_sessions",source="demo")
        assert demo["source"]=="demo" and demo["total"]==3
        alerts=tool("search_events",category="alert",source="demo")
        assert alerts["total"]==3
        item=next(x for x in alerts["items"] if x["rule"]=="ST-007")
        ev=tool("alert_evidence",source="demo",session=item["sid"],pos=item["pos"])
        assert ev["source"]=="demo"
        links=tool("search_events",source="demo",pairing="matched")
        assert links["total"]==39
        peer=links["items"][0]
        assert tool("related",source="demo",sessions=[peer["sid"],peer["peer_sid"]],kind="dns")["items"]
        assert not tool("inspect_profile",source="demo",session=item["sid"])["available"]
        assert tool("hunt",source="demo",sessions=[i["id"] for i in demo["items"]])["total_hits"]==59
        tool("search_events",category="alert",fail=True)
        print("PASS Codex app-server: 7/7 read-only tools called, 59 demo hits, private scope closed, demo 3 sessions, 3 alerts, ST-007 evidence, 39 links. No model call.",flush=True)
if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("codex",type=Path)
    ap.add_argument("exe",type=Path)
    ap.add_argument("--installed",action="store_true")
    a=ap.parse_args()
    check(a.codex,a.exe,a.installed)
