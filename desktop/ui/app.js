'use strict';
const pageTitles={overview:'總覽',events:'事件檢視器',packets:'封包分析',processes:'程序樹',alerts:'告警中心',rules:'偵測規則',history:'歷史調查',reputation:'程序信譽',intelligence:'威脅情報',integrations:'整合設定'};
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
 if(!isExplorer()||page==='packets'&&!packetMode())setText('count',num(session.rows.length)+(packetMode()?' 個封包':' 筆事件'));
 draw(true)
}
function setPolicy(name){
 policy=name;show('policyBadge',!!name);$('policies').title=name?'誤報例外　'+name:'誤報例外'
}
function status(){
 const s=session,m=s.meta,on=busy(),packet=packetMode(),loading=s.offset+waiting.length<m.size;
 const state=m.state,live=m.live,fail=!!m.error,net=s.stats.network_etw||{};
 const loss=[net,s.stats].some(v=>v.events_lost||v.buffers_lost||v.queue_dropped)||s.detect.source_loss;
 const partial=loss||s.detect.coverage_limited||s.header.network_etw===false;
 const text=fail?'未完成':state==='indexing'?'正在整理':paused?'畫面已暫停':state==='stopping'?'停止中':on||loading?
   (live?(state==='starting'?'準備中':'即時監察'):'正在載入'):m.archive_id?'歷史 S'+m.archive_id:isDemo()?'實測示例':live?'已停止':m.kind==='idle'?'待命':'檔案重播';
 setText('state',text);$('state').dataset.mode=fail?'bad':paused?'paused':on?'live':isDemo()?'demo':'';
 setText('source',isDemo()?'已代換識別資料':m.label);$('source').title=m.label;
 $('alertBadge').parentElement.setAttribute('aria-description',s.meta.kind==='timeline'?num(s.alertTotal)+' 項待覆核':'只適用於完整時間線');
 setText('alertBadge',s.alertTotal);show('alertBadge',s.alertTotal>0);
 show('start',!on);show('stop',on);show('pause',on&&live&&state==='running');
 $('stop').disabled=['stopping','indexing'].includes(state);$('pause').replaceChildren(icon(paused?'play':'pause'),paused?'繼續畫面':'暫停畫面');
 $('open').disabled=on||loading||!!hist.pending;$('sample').disabled=on||loading||!!hist.pending;$('start').disabled=loading||!!hist.pending;
 $('save').disabled=on||loading||!s.offset;
 reputationStatus();
 intelControls();
 const msg=fail?m.error:m.archive_error||m.inspection_error|| (paused?'畫面已暫停，收集仍在繼續。待顯示 '+num(waiting.length)+' 筆記錄。':
  loss?'來源報告遺失事件或緩衝區，結果只涵蓋已收集的資料。':
  s.detect.coverage_limited?'部分事件未能納入關聯分析，請查看收集及偵測統計。':
  m.note&&live?m.note:state==='starting'&&live&&m.kind!=='basic'?'正在等待 Windows UAC 確認及收集器連線。':'');
 show('notice',!!msg);setText('notice',msg);$('notice').classList.toggle('bad',!!(fail||loss||m.archive_error));
 const healthLabel=fail?'記錄未完成':partial?'收集受限':on?live?'正在收集':'正在讀取':
   m.kind==='timeline'?'時間線　·　'+(s.detect.ruleset?'規則 v'+s.detect.ruleset:'載入中'):
   m.kind==='packet'?'已解碼 '+num(s.decoded)+' / '+num(s.rows.length):modeNames[m.kind];
 $('health').replaceChildren(icon(fail||partial?'warning':'pulse',15),healthLabel);
 $('health').classList.toggle('warning',!!(fail||partial));
 setText('volume',bytes(m.bytes||0));setText('clock',live?(m.elapsed/1000).toFixed(1)+' / '+m.duration+' 秒':
   s.rows.length?iso(s.low).slice(0,10):'');
 if(!isExplorer()||page==='packets'&&!packet)setText('count',num(s.rows.length)+(packet?' 個封包':' 筆事件'))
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
 else {historyFinished();integrationFinished(m)}
}
function scheduled(m){return busy()||session.offset+waiting.length<m.size}
window.receive=m=>{
 switch(m.type){
  case 'init':initIntegration(m.integration);securityStatus(m.security,true);rules=m.rules;it.pack=m.intel;showYaraConfig(m.yara);setPolicy(m.policy);setText('version','v'+m.version);setText('databaseName',m.database);poll();break;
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
  case 'info':notify(m.message);break;
  case 'saved':if(m.full)session.saved=true;notify('已另存 '+m.name);break;
  case 'history_wait':setTimeout(()=>send('history_poll'),55);break;
  case 'history':historyResult(m);break;
  case 'error':if(m.history)historyError(m.message);notify(m.message,true);break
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
$('packetStart').append(empty('開啟或擷取封包','支援 PCAPNG 和 PCAP。程序及網絡事件沒有原始封包內容。','packet',
 box('actionRow',button('開啟記錄',()=>openFile(true),'','folder'),button('擷取封包',()=>capture('packet'),'primary','play'))));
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
