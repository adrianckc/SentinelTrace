'use strict';
// The DB accepts typed operations only. Keep database IDs separate from the
// current in-memory session ID, including when a history session is replayed.
const hist={tab:'sessions',pending:null,totals:null,result:null,chosen:new Set(),pivot:null,scope:[],jump:null,offset:0};
const pairNames={matched:T('單一候選'),ambiguous:T('有歧義'),unmatched:T('未配對')};
const pairReasons={exact_flow:T('協定、完整雙向端點及時間相符'),incomplete_flow:T('缺少協定或完整端點'),no_observation:T('時窗內沒有相符的網絡事件'),
 outside_lifetime:T('超出程序有效期或身份核對時段'),
 no_time:T('缺少有效時間戳'),no_host:T('匯入時未指定同機標籤'),identity_unverified:T('只有 PID 或缺少已核實的程序身份'),
 multiple_identities:T('有多個不同的程序實例'),conflicting_observation:T('另有未核實身份的活動'),too_many:T('候選觀察超出比對上限')};
const pairMethods={bracketed_etw:T('網絡 ETW · 前後核對指定程序'),timeline_etw:T('完整時間線 ETW'),snapshot:T('已核實擁有者的 TCP 快照')};
const pivots={dns:T('DNS 網域'),endpoint:T('網絡端點'),file:T('檔案路徑'),registry:T('機碼'),image:T('程序名稱'),rule:T('規則及目標')};
const originNames={live:T('本機監察'),import:T('匯入'),sample:T('示例')};
const sidName=id=>'S'+id;
function historyControls(){
 reputationControls();
 intelControls();
 const on=!!hist.pending||!finished()||protection.working;
 securityControls();
 $('archive').disabled=on||!!session.meta.error||!session.offset||!!session.meta.archive_id;
 $('report').disabled=on||!hist.chosen.size;
 $('verifyDb').disabled=on||!hist.totals?.sessions;
 $('historyRefresh').disabled=on;
 for(const b of $$('#historyTabs button,#hSearch button,#hKind'))b.disabled=on||!hist.totals?.sessions;
 const n=hist.chosen.size;
 setText('historySelection',n?T('已選 ')+n+T(' 個階段'):hist.tab==='sessions'?T('勾選工作階段以匯出報告'):'');
 show('clearSelection',n>0);
 $('clearSelection').disabled=on;
 show('historyBusy',!!hist.pending);
 $('historyPrev').disabled=on||!hist.result||!hist.offset;
 $('historyNext').disabled=on||!hist.result||hist.offset+hist.result.limit>=hist.result.total;
 if(page==='history')setText('count',T('歷史庫　')+num(hist.totals?.events||0)+T(' 筆事件'));
 $('start').disabled=on;$('open').disabled=on;$('sample').disabled=on
}
function historyRequest(task){
 if(hist.pending||!finished())return;
 hist.pending=task.kind;historyControls();send('history',{task})
}
function historyError(message){
 if(hist.pending){
   const was=hist.pending;hist.pending=null;reviewError(was);
   if(was==='intel')intelError(message);
   if(was==='links')session.linksLoaded=false;
   if(['sessions','related','search'].includes(was)){
     hist.result=null;hist.offset=0;
     $('historyTable').replaceChildren(empty(T('未能讀取結果'),T('請核對搜尋條件或資料庫，然後重新整理。'),'warning'));
     setText('historyRange',T('查詢失敗'))
   }
   historyControls()
 }
 hist.jump=null
}
function markArchived(){
 // A new explicitly named legacy database becomes plaintext on its first write.
 if(protection.info?.state==='empty'&&!protection.info.reserved)securityStatus({...protection.info,state:'plain'})
}
function historyResult({kind,data:d}){
 hist.pending=null;historyControls();
 if(kind==='cancel')return;
 if(kind==='intel')return intelResult(d);
 if(reviewResult(kind,d))return;
 if(kind==='links')return gotLinks(d);
 if(kind==='archive'){
   markArchived();
   session.meta.archive_id=d.saved[0].id;session.meta.archive_error='';session.saved=true;
   session.linksLoaded=false;status();hist.tab='sessions';hist.offset=0;
   const labels=d.saved.map(v=>sidName(v.id)).join('、');
   notify(d.saved.some(v=>v.created)?T('已存入歷史庫　')+labels:T('已有相同記錄，保留第一次分析　')+labels);
   hist.totals=null;
   if(page==='history')historyView(true);
   else historyFinished();
   return
 }
 if(kind==='verify'){
   modal(T('記錄完整性'),box('auditOk',icon('shieldCheck',22),T('已核對 ')+num(d.sessions_verified)+T(' 個工作階段及 ')+num(d.profiles_verified)+T(' 份程序分析')),
    el('p','',T('SQLite 結構、外鍵、記錄次序及 SHA-256 均通過檢查。雜湊涵蓋已存的記錄與封包內容，無法證明來源或排除蓄意改寫。')),
    el('p','caption','SQLite '+d.sqlite),box('dialogFoot',button(T('完成'),closeModal,'primary')));
   return
 }
 if(kind==='report'){
   modal(T('調查報告已儲存'),pairs([[T('檔案'),d.name],[T('工作階段'),d.sessions.map(sidName).join('、')],[T('大小'),bytes(d.bytes)],['SHA-256',d.sha256]]),
     el('p','caption',T('報告包含所選範圍的調查資料，分享前請檢查內容。')),box('dialogFoot',button(T('完成'),closeModal,'primary')));
   return
 }
 if(kind==='sessions'){
   hist.totals=d.totals;
   historyMetrics();
   if(!d.total){hist.tab='sessions';hist.chosen.clear()}
   if(hist.tab!=='sessions'){historyFetch(hist.offset);return}
 }
 if(kind!==hist.tab)return;
 hist.result=d;hist.offset=d.offset;
 renderHistory();historyControls();
 if(kind==='sessions'&&finished()&&packetMode()&&!session.linksLoaded)historyFinished()
}
function historyFinished(){
 const s=session,m=s.meta;
 if(m.archive_id&&!m.error){s.saved=true;markArchived()}
 if(hist.jump&&m.state==='error')hist.jump=null;
 if(hist.jump&&hist.jump.sid===m.archive_id){
   const jump=hist.jump;hist.jump=null;
   if(jump.rule){
     const a=s.alerts.find(a=>a.rule_id===jump.rule&&a.event_unix_us===jump.ts&&a.idx===jump.pos);
     if(a)selectAlert(a.idx);
     else {go('alerts');notify(T('本次重播未找到相同告警。歷史庫保留原有決定。'),true)}
   }else if(jump.seq)explore(null,'',jump.seq)
 }
 if(page==='history'&&!hist.pending&&!hist.totals){historyView(true);return}
 if(m.error||!packetMode()||s.linksLoaded||hist.pending||m.archive_error)return;
 if(m.archive_id||m.companion){
    s.linksLoaded=true;s.linkOffset=0;s.hasLinks=false;
    historyRequest({kind:'links',id:s.id,offset:0})
 }
}
function gotLinks(d){
 const s=session;
 if(d.id!==s.id||!packetMode())return;
 if(!d.items.length&&s.linkOffset<d.total){notify(T('缺少配對記錄，請核對完整性。'),true);return}
 for(const link of d.items){
   const r=s.bySeq.get(link.seq);
   if(!r)continue;
   r.link=link;r.pid=link.pid??undefined;r.name=link.image||'';
   r.baseSearch??=r.search;r.search=[r.baseSearch,r.pid,r.name,link.state,link.birth].join(' ').toLowerCase()
 }
 s.linkOffset+=d.items.length;
 if(s.linkOffset<d.total){historyRequest({kind:'links',id:s.id,offset:s.linkOffset});return}
 s.hasLinks=true;s.transient=d.transient;s.matched=d.matched;s.ambiguous=d.ambiguous;
 if(isExplorer()){refreshExplorer(true);inspect(true)}
 if(page==='overview')dashboard();
 if(s.meta.live&&page!=='history')notify(T('單一候選 ')+num(s.matched)+T('　·　有歧義 ')+num(s.ambiguous)+T('　·　未配對 ')+num(d.total-d.matched-d.ambiguous));
 if(page==='history'&&!hist.totals)historyView(true)
}
function pairButton(r){
 const l=r.link;
 return button(l.state==='matched'?T('候選　')+l.image+' · PID '+l.pid:pairNames[l.state]+'　'+pairReasons[l.reason],
  ()=>pairDetail(r),'pairLine '+l.state,'network',T('查看封包配對依據'))
}
function pairDetail(r){
 const l=r.link,where=l.peer_sid?(session.transient?T('暫時觀察'):sidName(l.peer_sid))+' #'+l.peer_seq:null;
 const foot=box('dialogFoot',button(T('關閉'),closeModal));
 if(l.peer_sid&&!session.transient)foot.append(button(T('查看來源事件'),()=>{closeModal();restoreHistory({sid:l.peer_sid,seq:l.peer_seq})},'primary','arrow'));
 modal(T('封包 #')+r.seq+'　·　'+pairNames[l.state],
   pairs([[T('程序'),l.image],['PID',l.pid],[T('建立識別值'),l.birth],[T('依據'),pairReasons[l.reason]],[T('來源'),pairMethods[l.method]],[T('事件'),l.peer_event],
   [T('證據位置'),where],[T('事件減封包'),l.delta_us!=null?num(l.delta_us)+' µs':null],[T('封包時間'),precise(r.time)],[T('端點'),r.raw.decoded?[r.raw.decoded.source,r.raw.decoded.destination].join(' → '):null]]),
   el('p','caption',T('TCP ETW 時窗 ±2 秒，已核實 TCP 快照 ±500 毫秒。UDP ETW 另核對方向及 ±250 毫秒。候選只代表已觀察的活動，無法證明程序擁有封包。')),
   session.transient?el('p','caption',T('目前屬暫時配對。存入歷史庫可一併保留封包及程序觀察，並開啟證據。')):null,foot)
}
function historyView(force=false){
 historyControls();
 if(!finished()){
   hist.totals=null;
   $('historyTable').replaceChildren(empty(T('等待目前工作階段完成'),T('停止監察或完成載入後，即可查閱及儲存歷史。'),'clock'));return
 }
 if(vaultRequired()){
  hist.totals=null;
  $('historyTable').replaceChildren(empty(protection.info.state==='locked'?T('歷史庫已上鎖'):protection.info.state==='error'?T('資料庫需要檢查'):T('建立你的加密歷史庫'),
    protection.info.state==='empty'?T('建立密碼後即可存入目前記錄。'):T('請先檢查並解鎖歷史庫。'),'shieldCheck'));return
 }
 if(force&&!hist.pending)historyRequest({kind:'sessions',offset:hist.tab==='sessions'?hist.offset:0})
}
function historyMetrics(){
 const t=hist.totals;
 const metrics=[[T('工作階段'),t.sessions,'clock','sessions'],[T('事件及封包'),t.events,'list','all'],
   [T('待覆核告警'),t.active,'shield','alert'],[T('單一候選封包'),t.matched,'network','matched']];
 $('historyMetrics').replaceChildren(...metrics.map(([label,value,key,action])=>{
   const b=button('',()=>{
     if(hist.pending)return;
     if(action==='sessions')return historyTab('sessions');
     resetSearch();
     if(action==='alert'){$('hCategory').value='alert';$('hDisposition').value='active';more(true)}
     if(action==='matched'){$('hCategory').value='packet';$('hPair').value='matched';more(true)}
     historyTab('search')
   },'histMetric '+action);
   b.disabled=!t.sessions;b.append(icon(key,19),box('stack',span('caption',label),el('strong','',num(value))));return b
 }))
}
function historyTab(tab){
 if(hist.pending||!finished()||!hist.totals?.sessions)return;
 hist.tab=tab;hist.offset=0;historyFetch(0)
}
function more(on){show('extraFilters',on);toggle($('hMore'),on)}
function resetSearch(){
 $('hSearch').reset();hist.pivot=null;hist.scope=[];more(false)
}
function searchSpec(offset){
 const n=id=>$(id).value===''?null:Number($(id).value);
 const stamp=(id,end=false)=>$(id).value?Date.parse($(id).value+':00+08:00')*1000+(end?59999999:0):null;
 const from=stamp('hFrom'),to=stamp('hUntil',true);
 if(new TextEncoder().encode($('hq').value.trim()).length>512){notify(T('關鍵字最多 512 UTF-8 bytes。'),true);return null}
 if([from,to].some(t=>t!=null&&(!Number.isSafeInteger(t)||t<0))){notify(T('時間超出可搜尋範圍。'),true);return null}
 if(from!=null&&to!=null&&from>to){notify(T('開始時間不能遲於結束時間。'),true);return null}
 return {q:$('hq').value.trim(),session:n('hSession'),category:$('hCategory').value,protocol:$('hProto').value,pid:n('hPid'),port:n('hPort'),
    from_us:from,to_us:to,pairing:$('hPair').value,min_score:n('hScore'),disposition:$('hDisposition').value,pivot:hist.pivot,sessions:hist.scope,offset,limit:75}
}
function historyFetch(offset){
 if(hist.pending)return;
 if(hist.tab==='search'){
   if(!$('hSearch').reportValidity())return;
   const filter=searchSpec(offset);if(filter)historyRequest({kind:'search',filter})
 }else if(hist.tab==='related'){
   historyRequest({kind:'related',field:$('hKind').value,sessions:[...hist.chosen],offset})
 }else historyRequest({kind:'sessions',offset})
}
function restoreHistory(jump){
 if(hist.pending)return;
 confirmReplace(()=>{hist.jump=jump;send('restore',{sid:jump.sid})})
}
function archiveCurrent(){
 if(vaultRequired()){vaultAction('archive');return}
 const m=session.meta;
 const input=el('input');input.maxLength=96;input.id='hostLabel';input.placeholder=T('例如 lab-01-boot-2（選填）');
 const imported=!m.live&&!m.demo;
 const note=imported?box('stack',el('label','',T('同機標籤'),input),el('p','caption',T('同一部主機、同一次開機且時鐘一致的封包及網絡記錄請用相同標籤。留空時只索引，不推斷程序。'))):
   el('p','caption',m.companion?T('會同時儲存指定 PID 的網絡觀察及封包。'):T('完成後可在歷史庫重開及查閱記錄。'));
 const confirm=button(T('存入歷史庫'),()=>{
   if(new TextEncoder().encode(input.value.trim()).length>96){input.setCustomValidity(T('標籤最多 96 UTF-8 bytes'));input.reportValidity();return}
   closeModal();historyRequest({kind:'archive',id:session.id,host:imported?input.value.trim():''})
 },'primary','database');
 confirm.id='confirmArchive';input.oninput=()=>input.setCustomValidity('');
 modal(T('存入本機歷史庫'),pairs([[T('來源'),m.label],[T('資料'),num(session.rows.length)+(packetMode()?T(' 個封包'):T(' 筆事件'))+'　·　'+bytes(m.bytes)]]),note,
    el('p','',(protection.info?.state==='open'?T('以 SQLCipher 加密儲存。'):T('注意，這個歷史庫未加密。'))+T('會保留原始記錄及封包內容。相同來源及標籤只保留第一次分析。')),
    box('dialogFoot',button(T('取消'),()=>{closeModal();if(page==='history'&&!hist.totals)historyView(true)}),confirm))
}
function reportDialog(){
 const ids=[...hist.chosen];
 if(!ids.length)return;
 const title=el('input'),notes=el('textarea'),format=el('select');
 const include=el('input');include.type='checkbox';include.id='reportIntel';
 title.id='reportTitle';notes.id='reportNotes';format.id='reportFormat';
 title.placeholder=T('活動調查報告');title.maxLength=256;notes.rows=4;notes.maxLength=8192;notes.placeholder=T('記錄調查範圍、核對結果或待跟進事項');
 format.add(new Option(T('HTML　·　離線閱讀及列印'),'html'));format.add(new Option(T('JSON　·　結構化資料'),'json'));
 const submit=button(T('選擇儲存位置'),()=>{
   const enc=new TextEncoder();
   if(enc.encode(title.value).length>256||enc.encode(notes.value).length>8192){
     const target=enc.encode(title.value).length>256?title:notes;
     target.setCustomValidity(T('標題最多 256 bytes，備註最多 8 KiB'));target.reportValidity();return
   }
   closeModal();historyRequest({kind:'report',intel:include.checked,spec:{language:document.documentElement.lang,sessions:ids,title:title.value.trim(),notes:notes.value,format:format.value}})
 },'primary','export');
 submit.id='saveReport';title.oninput=notes.oninput=()=>{title.setCustomValidity('');notes.setCustomValidity('')};
 modal(T('匯出調查報告'),el('p','caption',T('範圍　')+ids.map(sidName).join('、')),el('label','',T('報告標題'),title),
    el('label','',T('調查備註'),notes),el('label','',T('輸出格式'),format),
    it.pack?el('label','check',include,T('按目前情報包重新比對，附上命中及證據')):null,
    el('p','caption',T('只包括所選階段，保留告警及證據摘要。最多列出 100 項告警、100 項跨階段線索、首 150 筆事件及 250 個封包配對結果。包含敏感欄位，沒有原始封包內容。')),
    box('dialogFoot',button(T('取消'),closeModal),submit))
}
function compact(s){
 const n=span('hClip',s);n.title=s||'';return n
}
function cell(...items){return el('td','',...items)}
function selectSession(s){
 const input=el('input');input.type='checkbox';input.value=s.id;input.checked=hist.chosen.has(s.id);input.setAttribute('aria-label',T('選取 S')+s.id);
 input.onchange=()=>{
   if(input.checked){
     if(hist.chosen.size>=20){input.checked=false;notify(T('每份報告最多選取 20 個工作階段。'),true);return}
     hist.chosen.add(s.id)
   }else hist.chosen.delete(s.id);
   input.closest('tr').classList.toggle('checked',input.checked);historyControls()
 };
 return input
}
function sessionDetails(s){
 modal(T('工作階段 S')+s.id,pairs([[T('記錄'),s.label],[T('來源'),originNames[s.origin]],[T('同機範圍'),s.scope||T('未指定')],
  [T('首次事件'),precise(s.first_us)],[T('最後事件'),precise(s.last_us)],[T('存入時間'),precise(s.saved_us)],
  [T('版本'),s.version],[T('記錄'),num(s.events)+T(' 筆事件　')+num(s.alerts)+T(' 項告警')],[T('告警已抑制'),s.alerts-s.active],
  [T('覆蓋'),s.limited?T('受限，請查閱統計'):s.kind==='packet'?T('沒有核心丟包統計'):T('未標示遺失')],
  [T('配對'),s.kind==='packet'?s.matched+T(' 個單一候選　')+s.ambiguous+T(' 個有歧義　')+(s.events-s.matched-s.ambiguous)+T(' 個未配對'):null],
  [T('備註'),s.note],[T('記錄 SHA-256'),s.digest]]),
   el('p','caption',T('重開時間線時會按目前規則及例外重新分析。歷史搜尋和調查報告保留封存時的告警。')),
   box('dialogFoot',button(T('關閉'),closeModal),s.inspected?button(T('程序信譽'),()=>{closeModal();openReview(s.id)},'','shieldCheck'):null,button(T('重開記錄'),()=>{closeModal();restoreHistory({sid:s.id})},'primary','folder')))
}
function sessionSearch(s,category=''){
 if(hist.pending)return;
 resetSearch();more(true);$('hSession').value=s.id;$('hCategory').value=category;historyTab('search')
}
function sessionRow(s){
 const tr=el('tr',hist.chosen.has(s.id)?'checked':'');tr.dataset.sid=s.id;
 const key=button(sidName(s.id),()=>sessionDetails(s),'text mono');
 const label=button('',()=>sessionDetails(s),'hLabel');
 label.append(compact(s.label));
 const origin=originNames[s.origin]+(s.scope.startsWith('import:')?'　/　'+s.scope.slice(7):'');
 const state=s.kind==='packet'?button(num(s.matched)+' / '+num(s.events)+T(' 候選'),()=>sessionSearch(s,'packet'),'text linkedCount'):
  s.alerts?button(num(s.active)+T(' 待覆核'),()=>sessionSearch(s,'alert'),'text') :span('caption','—');
 const controls=box('actionRow',button('',()=>sessionSearch(s),'iconBtn','search',T('搜尋此工作階段')),button(T('重開'),()=>restoreHistory({sid:s.id}),'hRestore','folder'));
 tr.append(cell(selectSession(s)),cell(key),cell(box('stack',label,span('caption ellip',origin))),
   cell(span('hType '+s.kind,icon(s.kind==='packet'?'packet':s.kind==='basic'?'network':'list',15),modeNames[s.kind])),
   cell(box('stack',span('mono',iso(s.first_us).slice(0,19)),span('caption',s.limited?T('覆蓋受限'):T('歷時 ')+((s.last_us-s.first_us)/1000000).toFixed(2)+T(' 秒')))),
   cell(num(s.events)),cell(box('actionRow',state,s.peak?badge(s.peak):null)),cell(controls));
 return tr
}
function detailHistory(e){
 const foot=box('dialogFoot',button(T('關閉'),closeModal));
 if(e.peer_sid)foot.append(button(T('配對證據'),()=>{closeModal();restoreHistory({sid:e.peer_sid,seq:e.peer_seq})},'','network'));
 foot.append(button(e.rule?T('重播告警'):T('定位記錄'),()=>{closeModal();restoreHistory(e)},'primary','arrow'));
 modal(sidName(e.sid)+'　'+(e.rule||'#'+e.seq),pairs([[T('來源'),e.label],[T('時間'),precise(e.ts)],[T('操作'),e.event],[T('摘要'),e.detail+(e.clipped?'…':'')],
    [T('程序'),e.image],['PID',e.pid],[T('建立識別值'),e.birth],[T('分數'),e.score],[T('處理'),e.disposition],[T('配對'),pairNames[e.pairing]],
    [T('候選程序'),e.peer_image],[T('候選 PID'),e.peer_pid],[T('配對依據'),pairReasons[e.reason]],[T('資料來源'),pairMethods[e.method]],
    [T('來源記錄'),e.peer_sid?'S'+e.peer_sid+' #'+e.peer_seq:null],[T('時間差'),e.delta_us!=null?num(e.delta_us)+' µs':null]]),foot)
}
function searchRow(e){
 const tr=el('tr');tr.dataset.sid=e.sid;tr.dataset.seq=e.seq??'';
 const actor=e.image||e.peer_image,pid=e.pid??e.peer_pid;
 const group=span('hType',dot(e.category),category(e.category)[0]);
 const detail=button('',()=>detailHistory(e),'hLabel');detail.append(compact(e.detail||e.event));
 const tag=e.rule?badge(e.score):e.pairing?span('hStatus '+e.pairing,pairNames[e.pairing]):span('caption',e.proto||'—');
 tr.append(cell(box('stack',span('mono',sidName(e.sid)),span('caption',e.rule||'#'+e.seq))),
   cell(box('stack',span('mono',time(e.ts)),span('caption',iso(e.ts).slice(0,10)))),cell(group),
   cell(box('stack',compact(actor||'—'),span('caption',pid!=null?(e.peer_sid?T('候選 PID '):'PID ')+pid:''))),
   cell(box('stack',detail,span('caption ellip',e.rule?(e.disposition==='active'?T('待覆核'):T('已抑制')):e.event))),
   cell(tag),cell(button(T('定位'),()=>restoreHistory(e),'hRestore','arrow')));
 return tr
}
function pivotSearch(p){
 if(hist.pending)return;
 resetSearch();hist.pivot={kind:p.kind,value:p.value};hist.scope=[...hist.chosen];historyTab('search')
}
function relatedRow(p){
 const tr=el('tr');tr.dataset.kind=p.kind;
 const value=button('',()=>pivotSearch(p),'hLabel');value.append(compact(p.value));
 tr.append(cell(span('hType',icon(({dns:'dns',file:'file',rule:'shield',registry:'registry',image:'process',endpoint:'network'})[p.kind],15),pivots[p.kind])),
    cell(value),cell(el('strong','',num(p.sources))),cell(num(p.hits)),
    cell(box('stack',span('mono',iso(p.first_us).slice(0,19)),span('caption',T('至 ')+iso(p.last_us).slice(0,19)))),
    cell(button(T('查看記錄'),()=>pivotSearch(p),'hRestore','arrow')));
 return tr
}
function renderHistory(){
 const d=hist.result,tab=hist.tab,host=$('historyTable');
 for(const b of $$('#historyTabs [data-tab]'))toggle(b,b.dataset.tab===tab);
 show('hSearch',tab==='search');show('hRelated',tab==='related');
 const scope=tab==='search'&&hist.pivot?box('hPivot',span('ellip',(hist.scope.length?hist.scope.map(sidName).join('、'):T('全部階段'))+'　/　'+pivots[hist.pivot.kind]+'　'+hist.pivot.value),
  button(T('移除範圍'),()=>{hist.pivot=null;hist.scope=[];historyFetch(0)},'text','x')):null;
 show('historyScope',!!scope);$('historyScope').replaceChildren(...(scope?[scope]:[]));
 const range=d.total?num(d.offset+1)+' – '+num(d.offset+d.items.length)+' / '+num(d.total):'0';
 setText('historyRange',range+(tab==='sessions'?T(' 個工作階段　·　')+(d.sqlite?'SQLite '+d.sqlite:T('未建立資料庫')):tab==='related'?T(' 項線索　·　')+(hist.chosen.size?T('已選階段'):T('全部階段')):T(' 筆結果　·　最新在前')));
 host.scrollTop=0;
 if(!d.items.length){
   if(tab==='sessions')host.replaceChildren(empty(T('歷史庫尚未有記錄'),T('按「存入目前記錄」，或在開始監察時選擇儲存。SQLite 檔只在首次儲存時建立。'),'database'));
   else if(tab==='related')host.replaceChildren(empty(T('未找到重複指標'),T('選取至少兩份不同來源，或取消選取以比較全部工作階段。'),'network'));
   else host.replaceChildren(empty(T('未有符合條件的記錄'),T('請檢查時間、類別及進階條件。'),'search'));
   return
 }
 const [labels,row]=tab==='sessions'?[['','ID',T('工作階段'),T('模式'),T('開始時間 (HKT)'),T('事件'),T('告警／配對'),T('操作')],sessionRow]:
   tab==='related'?[[T('關聯欄位'),T('相同值'),T('不同來源'),T('命中'),T('首次及最後出現 (HKT)'),T('調查')],relatedRow]:
    [[T('記錄'),T('時間 (HKT)'),T('類別'),T('程序'),T('目標或操作'),T('風險／配對'),T('調查')],searchRow];
 const header=el('tr','',...labels.map(v=>el('th','',v)));
 const table=el('table','hGrid '+(tab==='search'?'results':tab),el('thead','',header),el('tbody','',...d.items.map(row)));
 host.replaceChildren(table)
}
$('archive').onclick=archiveCurrent;$('report').onclick=reportDialog;
$('verifyDb').onclick=()=>historyRequest({kind:'verify'});
$('clearSelection').onclick=()=>{hist.chosen.clear();historyControls();if(hist.tab==='related')historyFetch(0);else if(hist.result)renderHistory()};
$('historyRefresh').onclick=()=>historyView(true);
for(const b of $$('#historyTabs [data-tab]'))b.onclick=()=>historyTab(b.dataset.tab);
$('hSearch').onsubmit=e=>{e.preventDefault();historyFetch(0)};
$('hClear').onclick=()=>{resetSearch();historyFetch(0)};
$('hMore').onclick=()=>more($('extraFilters').hidden);
$('hKind').onchange=()=>historyFetch(0);
$('historyPrev').onclick=()=>historyFetch(Math.max(0,hist.offset-hist.result.limit));
$('historyNext').onclick=()=>historyFetch(hist.offset+hist.result.limit);
