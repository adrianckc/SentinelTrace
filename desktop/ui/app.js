'use strict';
const pageTitles={overview:T('總覽'),events:T('事件檢視器'),packets:T('封包分析'),processes:T('程序樹'),alerts:T('告警中心'),rules:T('偵測規則'),history:T('歷史調查'),reputation:T('程序信譽'),intelligence:T('威脅情報'),integrations:T('整合設定')};
let page='overview',policy=null,rules=[],paused=false,waiting=[],pollTimer,renderTimer,pendingPoll=false,lastPaint=0;
const isExplorer=()=>page==='events'||page==='packets';
function draw(force=false){
 clearTimeout(renderTimer);lastPaint=performance.now();
 if(isExplorer())refreshExplorer(force);
 else if(page==='overview')dashboard();
 else if(page==='processes')processes();
 else if(page==='alerts')alerts();
 else if(page==='rules')rulesView();
 else if(page==='history')historyView(force);
 else if(page==='intelligence')intelView(force);
 else if(page==='integrations')integrationView(force);
 else if(page==='reputation')reputationView(force)
}
function scheduleRender(){
 clearTimeout(renderTimer);
 const ms=performance.now()-lastPaint;
 if(finished()||ms>220)draw();
 else renderTimer=setTimeout(draw,220-ms)
}
function go(next){
 page=next;setText('heading',pageTitles[page]);show('tip',false);show('menu',false);
 const target=isExplorer()?'explorer':page;
 for(const node of $$('.page'))node.hidden=node.id!==target;
 for(const b of $$('[data-page]')){
    if(b.dataset.page===page)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')
 }
 if(!isExplorer()||page==='packets'&&!packetMode())setText('count',num(session.rows.length)+(packetMode()?T(' 個封包'):T(' 筆事件')));
 draw(true)
}
function setPolicy(name){
 policy=name;show('policyBadge',!!name);$('policies').title=name?T('誤報例外　')+name:T('誤報例外')
}
function status(){
 const s=session,m=s.meta,on=busy(),packet=packetMode(),loading=s.offset+waiting.length<m.size;
 const state=m.state,live=m.live,fail=!!m.error,net=s.stats.network_etw||{};
 const loss=[net,s.stats].some(v=>v.events_lost||v.buffers_lost||v.queue_dropped)||s.detect.source_loss;
 const partial=loss||s.detect.coverage_limited||s.header.network_etw===false;
 const text=fail?T('未完成'):state==='indexing'?T('正在整理'):paused?T('畫面已暫停'):state==='stopping'?T('停止中'):on||loading?
   (live?(state==='starting'?T('準備中'):T('即時監察')):T('正在載入')):m.archive_id?T('歷史 S')+m.archive_id:isDemo()?T('實測示例'):live?T('已停止'):m.kind==='idle'?T('待命'):T('檔案重播');
 setText('state',text);$('state').dataset.mode=fail?'bad':paused?'paused':on?'live':isDemo()?'demo':'';
 setText('source',isDemo()?T('已代換識別資料'):m.label);$('source').title=isDemo()?T(m.label):m.label;
 $('alertBadge').parentElement.setAttribute('aria-description',s.meta.kind==='timeline'?num(s.alertTotal)+T(' 項待覆核'):T('只適用於完整時間線'));
 setText('alertBadge',s.alertTotal);show('alertBadge',s.alertTotal>0);
 show('start',!on);show('stop',on);show('pause',on&&live&&state==='running');
 $('stop').disabled=['stopping','indexing'].includes(state);$('pause').replaceChildren(icon(paused?'play':'pause'),paused?T('繼續畫面'):T('暫停畫面'));
 $('open').disabled=on||loading||!!hist.pending;$('sample').disabled=on||loading||!!hist.pending;$('start').disabled=loading||!!hist.pending;
 $('save').disabled=on||loading||!s.offset;
 reputationStatus();
 intelControls();
 const msg=fail?m.error:m.archive_error||m.inspection_error|| (paused?T('畫面已暫停，收集仍在繼續。待顯示 ')+num(waiting.length)+T(' 筆記錄。'):
  loss?T('來源報告遺失事件或緩衝區，結果只涵蓋已收集的資料。'):
  s.detect.coverage_limited?T('部分事件未能納入關聯分析，請查看收集及偵測統計。'):
  m.note&&live?m.note:state==='starting'&&live&&m.kind!=='basic'?T('正在等待 Windows UAC 確認及收集器連線。'):'');
 show('notice',!!msg);setText('notice',T(msg));$('notice').classList.toggle('bad',!!(fail||loss||m.archive_error));
 const healthLabel=fail?T('記錄未完成'):partial?T('收集受限'):on?live?T('正在收集'):T('正在讀取'):
   m.kind==='timeline'?T('時間線　·　')+(s.detect.ruleset?T('規則 v')+s.detect.ruleset:T('載入中')):
   m.kind==='packet'?T('已解碼 ')+num(s.decoded)+' / '+num(s.rows.length):modeNames[m.kind];
 $('health').replaceChildren(icon(fail||partial?'warning':'pulse',15),healthLabel);
 $('health').classList.toggle('warning',!!(fail||partial));
 setText('volume',bytes(m.bytes||0));setText('clock',live?(m.elapsed/1000).toFixed(1)+' / '+m.duration+T(' 秒'):
   s.rows.length?iso(s.low).slice(0,10):'');
 if(!isExplorer()||page==='packets'&&!packet)setText('count',num(s.rows.length)+(packet?T(' 個封包'):T(' 筆事件')))
}
function poll(){
 clearTimeout(pollTimer);if(pendingPoll)return;
 pendingPoll=true;send('poll',{id:session.id,offset:session.offset+waiting.length})
}
function batch(m){
 pendingPoll=false;
 const changed=m.id!==session.id;
 const lastState=session.meta.state,lastKind=session.meta.kind;
 if(changed){
   hist.totals=null;
   const unsaved=m.live||(m.reanalyzed&&session.unsaved&&!session.saved);
   newSession(m.id);session.meta=m;session.unsaved=unsaved;paused=false;waiting=[];byOrder=false;
   resetExplorer();resetAnalysis();show('toast',false)
 }
 if(m.offset!==session.offset+waiting.length){poll();return}
 const {rows,...meta}=m;session.meta=meta;
 if(changed)intelBegin();
 if(paused&&busy())waiting.push(...rows);
 else{
   paused=false;for(const row of waiting)ingest(row);waiting=[];
   for(const row of rows)ingest(row)
 }
 status();
 const kindChanged=lastKind!==m.kind;
 if(changed||kindChanged)go(m.kind==='packet'?'packets':m.live?'events':'overview');
 else if(!paused&&(rows.length||lastState!==m.state||finished()))scheduleRender();
 if(scheduled(m))pollTimer=setTimeout(poll,session.offset+waiting.length<m.size?2:180);
 else {historyFinished();integrationFinished(m);restoreDemoNavigation()}
}
function restoreDemoNavigation(){
 const raw=sessionStorage.getItem('demoNavigation');
 if(!raw)return;
 sessionStorage.removeItem('demoNavigation');
 const nav=JSON.parse(raw);
 if(!isDemo()||nav.id!==session.id||!Object.hasOwn(pageTitles,nav.page))return;
 const alert=session.alerts.find(a=>a.idx===nav.alertIndex);
 if(alert)alertIndex=alert.idx;
 if(nav.page==='events'&&nav.evidence&&alert)evidenceScope(alert,nav.seq);
 else if(nav.page==='events')explore(null,'',nav.seq);
 else go(nav.page)
}
function scheduled(m){return busy()||session.offset+waiting.length<m.size}
window.receive=m=>{
 switch(m.type){
  case 'init':initIntegration(m.integration);securityStatus(m.security,true);rules=m.rules;it.pack=m.intel;showYaraConfig(m.yara);setPolicy(m.policy);setText('version','v'+m.version);$('version').title=m.version;setText('databaseName',m.database);poll();break;
  case 'security_wait':setTimeout(()=>send('security',{action:{op:'poll'}}),70);break;
  case 'security':securityResult(m);break;
  case 'mcp_pack':if(m.path)selectMcpPack(m);break;
  case 'integration':integrationReceipt(m);break;
  case 'intel':intelReceipt(m);break;
  case 'sources':if($('capture').open)gotSources(m);else reviewSources(m);break;
  case 'changed':poll();break;
  case 'policy':setPolicy(m.name);poll();break;
  case 'batch':batch(m);break;
  case 'hex':gotBytes(m);break;
  case 'info':notify(T(m.message));break;
  case 'saved':if(m.full)session.saved=true;notify(T('已另存 ')+m.name);break;
  case 'history_wait':setTimeout(()=>send('history_poll'),55);break;
  case 'history':historyResult(m);break;
  case 'error':if(m.history)historyError(T(m.message));notify(T(m.message),true);break
 }
};
for(const b of $$('[data-icon]'))b.prepend(icon(b.dataset.icon,b.closest('#rail')?19:16));
for(const b of $$('[data-after]'))b.append(icon(b.dataset.after,15));
for(const b of $$('[data-page]'))b.onclick=()=>go(b.dataset.page);
$('open').onclick=()=>openFile();$('save').onclick=saveSession;
$('start').onclick=()=>capture(protection.info?.preferences.value.capture!=='auto'?protection.info.preferences.value.capture:page==='packets'?'packet':['alerts','processes','rules'].includes(page)?'timeline':'basic');
$('sample').onclick=()=>confirmReplace(()=>send('demo'));
$('stop').onclick=()=>{paused=false;send('stop',{id:session.id})};
$('pause').onclick=()=>{
 paused=!paused;
 if(!paused){for(const v of waiting)ingest(v);waiting=[];draw(true)}
 status()
};
$('help').onclick=help;$('health').onclick=health;$('policies').onclick=policies;
$('filterHelp').onclick=filterHelp;$('addFilter').onclick=conditions;
$('packetStart').append(empty(T('開啟或擷取封包'),T('支援 PCAPNG 和 PCAP。程序及網絡事件沒有原始封包內容。'),'packet',
 box('actionRow',button(T('開啟記錄'),()=>openFile(true),'','folder'),button(T('擷取封包'),()=>capture('packet'),'primary','play'))));
document.addEventListener('keydown',e=>{
 if(e.key==='Escape')show('menu',false);
 if(document.querySelector('dialog[open]')||!e.ctrlKey)return;
 switch(e.key.toLowerCase()){
  case 'f':
    e.preventDefault();
    if(page==='history'){historyTab('search');$('hq').select();break}
    if(page==='reputation'){repTab('profiles');$('hashQuery').select();break}
    if(page==='intelligence'){$('intelQuery').select();break}
    if(!isExplorer()&&!['processes','alerts'].includes(page)||page==='packets'&&!packetMode())go('events');
    $(page==='processes'?'procSearch':page==='alerts'?'alertSearch':'query').select();break;
  case 'o':e.preventDefault();$('open').click();break;
  case 's':e.preventDefault();$('save').click();break
 }
});
new ResizeObserver(()=>{if(page==='overview'&&session.id)histogram()}).observe($('chart'));
new ResizeObserver(()=>{if(isExplorer()&&session.id&&shown)renderRows(true)}).observe($('grid'));
send('init');
