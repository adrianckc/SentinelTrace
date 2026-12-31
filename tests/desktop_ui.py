"""Exercise the native Rust GUI through a temporary local WebView2 profile."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from desktop_driver import desktop, file_action
import replay


def ready(page, kind, previous=0):
    page.wait_for_function("""([kind,id]) => typeof session!=='undefined' && session.id>id &&
                             session.meta.kind===kind && finished()""",
                           arg=[kind, previous], timeout=16000)
    assert page.evaluate("session.meta.state") == "done", page.evaluate("session.meta.error")
    return page.evaluate("session.id")


def choose(page, name):
    page.locator(f"[data-page={name}]").click()


def query(page, expr, expected):
    page.fill("#query", expr)
    assert not page.is_visible("#queryError"), expr
    count = page.evaluate("shown.length")
    assert count == expected, (expr, count, expected)


def screenshot(page, output, name):
    if output:
        page.screenshot(path=output / (name + ".png"), animations="disabled")


def dashboard(page, output):
    assert page.locator("#metrics strong").all_text_contents() == ["64", "2", "2", "3"]
    assert page.locator("#alertBadge").inner_text() == "3"
    assert page.locator("#topAlerts .alertRow").count() == 3
    assert page.locator(".legendItem").count() == 5
    assert page.locator("#state").inner_text() == ("Demo" if page.input_value("#language") == "en" else "實測示例")
    screenshot(page, output, "Dashboard")
    page.click("#byTime")
    page.locator(".hit").first.click()
    assert page.is_visible("#lens") and 0 < page.evaluate("shown.length") < 64
    page.click("#backFromLens")
    page.click("#byOrder")
    page.locator("#legend .legendItem").first.click()
    assert page.evaluate("shown.length") == 54
    page.click("#resetLens")
    assert page.evaluate("shown.length") == 64
    choose(page, "rules")
    assert page.locator("#ruleList .item").count() == 7
    page.locator("#ruleList .item").last.click()
    assert "T1059" in page.locator("#ruleDetail").inner_text()
    choose(page, "packets")
    assert page.locator("#packetStart").is_visible()
    choose(page, "events")
    print("PASS desktop dashboard, histogram, category drilldown, source, 7 rules", flush=True)


def filters(page, output):
    assert page.locator(".gridRow").count() < 64
    page.locator("#grid").focus()
    page.keyboard.press("End")
    assert page.evaluate("selected.seq") == 64
    page.keyboard.press("ArrowUp")
    assert page.evaluate("selected.seq") == 63
    page.keyboard.press("Space")
    page.click("#bookmarkOnly")
    assert page.evaluate("shown.map(x=>x.seq)") == [63]
    page.click("#bookmarkOnly")
    query(page, "marked", 1)
    page.locator(".gridRow .pinCell").first.click()
    assert page.evaluate("session.marked") == 0
    for expr, n in [("pid == 1001",16),("file",54),("registry",5),("network || dns",2),
                    ("dns.name contains localhost",1),("tcp.port == 51002",1),
                    ("score >= 70 && rule == ST-003",32),("rule == ST-007",6),
                    ("pid == 1001 && (dns || tcp)",2)]:
        query(page, expr, n)
    page.fill("#query", "pid === abc")
    assert page.is_visible("#queryError") and page.evaluate("shown.length") == 2
    query(page, "", 64)
    page.click("#addFilter")
    page.select_option("#field","pid")
    page.fill("#value","1001")
    page.press("#value","Enter")
    assert page.evaluate("shown.length") == 16
    page.locator(".gridRow").first.click(button="right")
    page.locator("#menu button").nth(1).click()
    assert "birth" in page.input_value("#query") and page.evaluate("shown.length") == 16
    page.locator("#columns .column").first.click()
    assert page.evaluate("shown[0].seq") == 64
    page.locator("#columns .column").first.click()
    query(page, "", 64)
    page.locator("#detailTools button").last.click()
    assert page.is_visible("#detail .raw")
    page.locator("#detailTools button").last.click()
    query(page, "rule == ST-007", 6)
    page.locator(".gridRow").last.click()
    screenshot(page, output, "Events")
    page.locator("#detailTools button").nth(1).click()
    assert page.is_visible("#tree") and page.locator(".person").count() == 2
    assert page.evaluate("personKey") == "1001/seq:102"
    page.locator(".caret").click()
    assert page.locator(".person").count() == 1
    page.fill("#procSearch","1001")
    assert page.locator(".person").count() == 1
    page.click("#processDetail .primary")
    assert page.evaluate("shown.length") == 16
    page.click("#backFromLens")
    print("PASS virtualized table, keyboard, bookmarks, expressions, error recovery, menu, process tree",flush=True)


def decisions(page, proc, cli, root, output):
    choose(page,"alerts")
    assert page.locator("#allEvidence").inner_text() == ("View all 32 evidence items" if page.input_value("#language") == "en" else "查看全部 32 項證據")
    page.select_option("#level","low")
    assert page.locator("#queue .item").count() == 1
    assert page.locator(".factor").count() == 5
    page.select_option("#level","all")
    page.fill("#alertSearch","ST-007")
    assert page.locator("#queue .item").count() == 1
    page.fill("#alertSearch","")
    page.click("#queue [data-rule=ST-007]")
    screenshot(page,output,"Evidence")
    page.locator(".seqBtn").first.click()
    assert page.evaluate("shown.map(x=>x.seq)") == [48,49,50,58,62,63]
    assert page.evaluate("selected.seq") == 48
    page.click("#backFromLens")
    assert page.locator("#queue .on").get_attribute("data-rule") == "ST-007"
    bundle=root/"evidence.json"
    file_action(page,proc,"#saveEvidence",bundle)
    evidence=json.loads(bundle.read_bytes())
    assert evidence["complete"] and evidence["alert"]["rule_id"]=="ST-007"
    assert evidence["alert"]["evidence_sequences"] == [r["sequence"] for r in evidence["records"]]
    assert evidence["summary"]["events"] == 64 and evidence["detection"]["alerts"] == 3
    page.locator("#queue [data-rule=ST-003]").nth(1).click()
    page.click("#newException")
    page.fill("#reason","Verified demo data only")
    page.select_option("#expiry","1")
    policy=root/"sample-policy.json"
    file_action(page,proc,"#modal .primary",policy)
    e=json.loads(policy.read_bytes())["entries"][0]
    assert e["max_score"]==55 and e["rule_id"]=="ST-003" and e["reason"]=="Verified demo data only"
    assert page.locator("#alertBadge").inner_text() == "3"
    before=page.evaluate("session.id")
    page.click("#policies")
    file_action(page,proc,"#modal .primary",policy,save=False)
    before=ready(page,"timeline",before)
    assert page.locator("#alertBadge").inner_text() == "2"
    choose(page,"alerts")
    page.select_option("#alertState","suppressed")
    assert page.locator("#queue .item").count()==1
    assert "Verified demo data only" in page.locator("#alertDetail").inner_text()
    assert page.is_disabled("#newException")
    archive=root/"reviewed.jsonl"
    file_action(page,proc,"#save",archive)
    reviewed = replay.read(archive.read_bytes())
    assert reviewed == replay.read(replay.run(cli,"--analyze","Example.ndjson","--exceptions",policy,"--json"))
    assert sorted((a["score"],a["disposition"]) for a in replay.check_evidence(reviewed)) == [
        (35,"active"),(55,"suppressed"),(80,"active")]
    page.click("#policies")
    page.locator("#modal .dialogFoot button").first.click()
    before=ready(page,"timeline",before)
    file_action(page,proc,"#open",archive,save=False)
    before=ready(page,"timeline",before)
    assert page.evaluate("session.meta.label")=="reviewed.jsonl"
    assert page.evaluate("session.alertTotal")==3
    archive2=root/"replayed.jsonl"
    file_action(page,proc,"#save",archive2)
    assert replay.read(archive2.read_bytes()) == replay.read(replay.run(cli,"--analyze",archive,"--json"))
    page.click("#health")
    assert "queue_dropped" in page.locator("#modalContent").inner_text()
    page.keyboard.press("Escape")
    print("PASS native evidence, explicit exception, suppressed 55 and active 80, JSONL replay identical to CLI",flush=True)


def untrusted(page,proc,root):
    path=root/"untrusted.jsonl"
    src=replay.sample()
    src[1]["actor"]["name"]="<img src=x onerror=alert(1)>.exe"
    src.insert(-1,dict(event="alert",title="untrusted",score=100,rule_id="FORGED"))
    path.write_text(replay.lines(src),encoding="utf-8")
    before=page.evaluate("session.id")
    file_action(page,proc,"#open",path,save=False)
    before=ready(page,"timeline",before)
    assert page.evaluate("session.alerts.every(a=>a.rule_id!=='FORGED')")
    choose(page,"events")
    assert page.locator(".gridRow").first.locator(".name").inner_text().startswith("<img")
    assert not page.locator("img").count()
    broken=root/"truncated.jsonl"
    broken.write_text(replay.lines(src[:-1]),encoding="utf-8")
    file_action(page,proc,"#open",broken,save=False)
    page.wait_for_function("id=>session.id>id && finished()",arg=before)
    assert page.evaluate("session.meta.state")=="error"
    assert "incomplete" in page.locator("#notice").inner_text()
    print("PASS imported text stays inert, forged alerts discarded, truncated recording labeled incomplete",flush=True)


def packets(page,proc,cli,root,pcap,port):
    ready(page,"packet")
    original=pcap.read_bytes()
    def cli_rows(path):
        return replay.read(replay.run(cli,"--read",path,"--json","--dns-port",str(port)))[:-1]
    rows=cli_rows(pcap)
    assert page.evaluate("session.rows.map(r=>r.raw.decoded)") == [r["decoded"] for r in rows]
    page.wait_for_selector(".hexRow")
    n=rows[0]["captured"]
    assert page.evaluate("showFrame.message.length")==n
    page.locator(".layer[data-key=ip] summary").click()
    assert page.locator(".digits .lit").count()==20
    page.locator(".layer[data-key=transport] summary").click()
    assert page.locator(".digits .lit").count()==8
    page.locator(".layer[data-key=dns] summary").click()
    assert page.locator(".digits .lit").count()==n-28
    page.locator("#detailTools button").nth(1).click()
    assert page.evaluate("shown.length")>=2 and page.evaluate("new Set(shown.map(flowKey)).size") == 1
    page.click("#backFromLens")
    query(page,"udp && dns",6)
    query(page,"dns.name == sentinel.test",12)
    selected=root/"dns.pcapng"
    file_action(page,proc,"#saveFilter",selected)
    assert cli_rows(selected)==[r for r in rows if r["decoded"]["dns"]]
    full=root/"full.pcapng"
    file_action(page,proc,"#save",full)
    assert full.read_bytes()==original and pcap.read_bytes()==original
    choose(page,"overview")
    assert page.evaluate("session.flows.size")>=4
    print("PASS",len(rows),"packets, layer byte offsets, flow, 12 DNS packets exported, byte-exact full PCAPNG",flush=True)


def raw_frames(page,proc,root):
    # One unknown protocol with more than two pages, then another small frame.
    path=root/"unknown.pcap"
    large=bytes(range(256))*10
    path.write_bytes(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,101)+
                     struct.pack("<IIII",1700000000,17,len(large),len(large))+large+
                     struct.pack("<IIII",1700000000,18,1,1)+b"\xaa")
    before=page.evaluate("session.id")
    file_action(page,proc,"#open",path,save=False)
    ready(page,"packet",before)
    page.wait_for_function("() => showFrame?.message?.length===2560")
    assert page.evaluate("showFrame.message.data")==list(large[:1024])
    for step in (1024,2048):
        page.locator(".byteHead button").last.click()
        page.wait_for_function("i=>showFrame.message.start===i",arg=step)
        assert page.evaluate("showFrame.message.data")==list(large[step:step+1024])
    page.locator(".gridRow").nth(1).click()
    page.wait_for_function("()=>showFrame?.message?.length===1")
    assert page.evaluate("showFrame.message.data")==[170]
    print("PASS unknown raw frames and 1024-byte pagination",flush=True)


def main():
    args=argparse.ArgumentParser()
    args.add_argument("desktop",type=Path)
    args.add_argument("--pcap",type=Path)
    args.add_argument("--dns-port",type=int)
    args.add_argument("--screenshots",type=Path,help="New directory for redacted timeline and generated packet examples only")
    a=args.parse_args()
    if a.screenshots:
        if a.pcap:
            args.error("Do not combine private PCAP verification and preview generation")
        a.screenshots.mkdir(parents=True, exist_ok=False)
    cli=a.desktop.resolve().with_name("sentineltrace.exe")
    with tempfile.TemporaryDirectory(prefix="gui05-",dir=Path("target").resolve()) as work:
        root=Path(work)
        with desktop(a.desktop) as (p,proc):
            ready(p,"timeline")
            dashboard(p,a.screenshots)
            filters(p,a.screenshots)
            decisions(p,proc,cli,root,a.screenshots)
            untrusted(p,proc,root)
            raw_frames(p,proc,root)
        if a.screenshots:
            with desktop(a.desktop,"--open",Path("Example.pcapng").resolve()) as (p,proc):
                ready(p,"packet")
                p.wait_for_selector(".hexRow")
                assert p.evaluate("session.rows.every(r=>r.src.ip==='192.0.2.10'||r.src.ip==='198.51.100.53')")
                p.locator(".layer[data-key=dns] summary").click()
                p.locator(".layer[data-key=dns] summary").click()
                p.wait_for_selector(".digits .lit")
                screenshot(p, a.screenshots, "Packets")
        if a.pcap:
            assert a.dns_port
            with desktop(a.desktop,"--open",a.pcap,"--dns-port",a.dns_port) as (p,proc):
                packets(p,proc,cli,root,a.pcap,a.dns_port)
    print("PASS desktop teardown, no app page errors or outbound requests observed")


if __name__=="__main__":
    main()
