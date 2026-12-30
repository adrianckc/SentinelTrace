'use strict';
// The DB accepts typed operations only. Keep database IDs separate from the
// current in-memory session ID, including when a history session is replayed.
const hist={tab:'sessions',pending:null,totals:null,result:null,chosen:new Set(),pivot:null,scope:[],jump:null,offset:0};
const pairNames={matched:'單一候選',ambiguous:'有歧義',unmatched:'未配對'};
const pairReasons={exact_flow:'協定、完整雙向端點及時間相符',incomplete_flow:'缺少協定或完整端點',no_observation:'時窗內沒有相符的網絡事件',
 outside_lifetime:'超出程序有效期或身份核對時段',
 no_time:'缺少有效時間戳',no_host:'匯入時未指定同機標籤',identity_unverified:'只有 PID 或缺少已核實的程序身份',
 multiple_identities:'有多個不同的程序實例',conflicting_observation:'另有未核實身份的活動',too_many:'候選觀察超出比對上限'};
const pairMethods={bracketed_etw:'網絡 ETW · 前後核對指定程序',timeline_etw:'完整時間線 ETW',snapshot:'已核實擁有者的 TCP 快照'};
const pivots={dns:'DNS 網域',endpoint:'網絡端點',file:'檔案路徑',registry:'機碼',image:'程序名稱',rule:'規則及目標'};
const originNames={live:'本機監察',import:'匯入',sample:'示例'};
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
 setText('historySelection',n?'已選 '+n+' 個階段':hist.tab==='sessions'?'勾選工作階段以匯出報告':'');
 show('clearSelection',n>0);
 $('clearSelection').disabled=on;
 show('historyBusy',!!hist.pending);
 $('historyPrev').disabled=on||!hist.result||!hist.offset;
 $('historyNext').disabled=on||!hist.result||hist.offset+hist.result.limit>=hist.result.total;
 if(page==='history')setText('count','歷史庫　'+num(hist.totals?.events||0)+' 筆事件');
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
     $('historyTable').replaceChildren(empty('未能讀取結果','請核對搜尋條件或資料庫，然後重新整理。','warning'));
     setText('historyRange','查詢失敗')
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
   notify(d.saved.some(v=>v.created)?'已存入歷史庫　'+labels:'已有相同記錄，保留第一次分析　'+labels);
   hist.totals=null;
   if(page==='history')historyView(true);
   else historyFinished();
   return
 }
 if(kind==='verify'){
   modal('記錄完整性',box('auditOk',icon('shieldCheck',22),'已核對 '+num(d.sessions_verified)+' 個工作階段及 '+num(d.profiles_verified)+' 份程序分析'),
    el('p','','SQLite 結構、外鍵、記錄次序及 SHA-256 均通過檢查。雜湊涵蓋已存的記錄與封包內容，無法證明來源或排除蓄意改寫。'),
    el('p','caption','SQLite '+d.sqlite),box('dialogFoot',button('完成',closeModal,'primary')));
   return
 }
 if(kind==='report'){
   modal('調查報告已儲存',pairs([['檔案',d.name],['工作階段',d.sessions.map(sidName).join('、')],['大小',bytes(d.bytes)],['SHA-256',d.sha256]]),
     el('p','caption','報告包含所選範圍的調查資料，分享前請檢查內容。'),box('dialogFoot',button('完成',closeModal,'primary')));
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
     else {go('alerts');notify('本次重播未找到相同告警。歷史庫保留原有決定。',true)}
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
 if(!d.items.length&&s.linkOffset<d.total){notify('缺少配對記錄，請核對完整性。',true);return}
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
 if(s.meta.live&&page!=='history')notify('單一候選 '+num(s.matched)+'　·　有歧義 '+num(s.ambiguous)+'　·　未配對 '+num(d.total-d.matched-d.ambiguous));
 if(page==='history'&&!hist.totals)historyView(true)
}
function pairButton(r){
 const l=r.link;
 return button(l.state==='matched'?'候選　'+l.image+' · PID '+l.pid:pairNames[l.state]+'　'+pairReasons[l.reason],
  ()=>pairDetail(r),'pairLine '+l.state,'network','查看封包配對依據')
}
function pairDetail(r){
 const l=r.link,where=l.peer_sid?(session.transient?'暫時觀察':sidName(l.peer_sid))+' #'+l.peer_seq:null;
 const foot=box('dialogFoot',button('關閉',closeModal));
 if(l.peer_sid&&!session.transient)foot.append(button('查看來源事件',()=>{closeModal();restoreHistory({sid:l.peer_sid,seq:l.peer_seq})},'primary','arrow'));
 modal('封包 #'+r.seq+'　·　'+pairNames[l.state],
   pairs([['程序',l.image],['PID',l.pid],['建立識別值',l.birth],['依據',pairReasons[l.reason]],['來源',pairMethods[l.method]],['事件',l.peer_event],
   ['證據位置',where],['事件減封包',l.delta_us!=null?num(l.delta_us)+' µs':null],['封包時間',precise(r.time)],['端點',r.raw.decoded?[r.raw.decoded.source,r.raw.decoded.destination].join(' → '):null]]),
   el('p','caption','TCP ETW 時窗 ±2 秒，已核實 TCP 快照 ±500 毫秒。UDP ETW 另核對方向及 ±250 毫秒。候選只代表已觀察的活動，無法證明程序擁有封包。'),
   session.transient?el('p','caption','目前屬暫時配對。存入歷史庫可一併保留封包及程序觀察，並開啟證據。'):null,foot)
}
function historyView(force=false){
 historyControls();
 if(!finished()){
   hist.totals=null;
   $('historyTable').replaceChildren(empty('等待目前工作階段完成','停止監察或完成載入後，即可查閱及儲存歷史。','clock'));return
 }
 if(vaultRequired()){
  hist.totals=null;
  $('historyTable').replaceChildren(empty(protection.info.state==='locked'?'歷史庫已上鎖':protection.info.state==='error'?'資料庫需要檢查':'建立你的加密歷史庫',
    protection.info.state==='empty'?'建立密碼後即可存入目前記錄。':'請先檢查並解鎖歷史庫。','shieldCheck'));return
 }
 if(force&&!hist.pending)historyRequest({kind:'sessions',offset:hist.tab==='sessions'?hist.offset:0})
}
function historyMetrics(){
 const t=hist.totals;
 const metrics=[['工作階段',t.sessions,'clock','sessions'],['事件及封包',t.events,'list','all'],
   ['待覆核告警',t.active,'shield','alert'],['單一候選封包',t.matched,'network','matched']];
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
 if(new TextEncoder().encode($('hq').value.trim()).length>512){notify('關鍵字最多 512 UTF-8 bytes。',true);return null}
 if([from,to].some(t=>t!=null&&(!Number.isSafeInteger(t)||t<0))){notify('時間超出可搜尋範圍。',true);return null}
 if(from!=null&&to!=null&&from>to){notify('開始時間不能遲於結束時間。',true);return null}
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
 const input=el('input');input.maxLength=96;input.id='hostLabel';input.placeholder='例如 lab-01-boot-2（選填）';
 const imported=!m.live&&!m.demo;
 const note=imported?box('stack',el('label','','同機標籤',input),el('p','caption','同一部主機、同一次開機且時鐘一致的封包及網絡記錄請用相同標籤。留空時只索引，不推斷程序。')):
   el('p','caption',m.companion?'會同時儲存指定 PID 的網絡觀察及封包。':'完成後可在歷史庫重開及查閱記錄。');
 const confirm=button('存入歷史庫',()=>{
   if(new TextEncoder().encode(input.value.trim()).length>96){input.setCustomValidity('標籤最多 96 UTF-8 bytes');input.reportValidity();return}
   closeModal();historyRequest({kind:'archive',id:session.id,host:imported?input.value.trim():''})
 },'primary','database');
 confirm.id='confirmArchive';input.oninput=()=>input.setCustomValidity('');
 modal('存入本機歷史庫',pairs([['來源',m.label],['資料',num(session.rows.length)+(packetMode()?' 個封包':' 筆事件')+'　·　'+bytes(m.bytes)]]),note,
    el('p','',(protection.info?.state==='open'?'以 SQLCipher 加密儲存。':'注意，這個歷史庫未加密。')+'會保留原始記錄及封包內容。相同來源及標籤只保留第一次分析。'),
    box('dialogFoot',button('取消',()=>{closeModal();if(page==='history'&&!hist.totals)historyView(true)}),confirm))
}
function reportDialog(){
 const ids=[...hist.chosen];
 if(!ids.length)return;
 const title=el('input'),notes=el('textarea'),format=el('select');
 const include=el('input');include.type='checkbox';include.id='reportIntel';
 title.id='reportTitle';notes.id='reportNotes';format.id='reportFormat';
 title.placeholder='活動調查報告';title.maxLength=256;notes.rows=4;notes.maxLength=8192;notes.placeholder='記錄調查範圍、核對結果或待跟進事項';
 format.add(new Option('HTML　·　離線閱讀及列印','html'));format.add(new Option('JSON　·　結構化資料','json'));
 const submit=button('選擇儲存位置',()=>{
   const enc=new TextEncoder();
   if(enc.encode(title.value).length>256||enc.encode(notes.value).length>8192){
     const target=enc.encode(title.value).length>256?title:notes;
     target.setCustomValidity('標題最多 256 bytes，備註最多 8 KiB');target.reportValidity();return
   }
   closeModal();historyRequest({kind:'report',intel:include.checked,spec:{sessions:ids,title:title.value.trim(),notes:notes.value,format:format.value}})
 },'primary','export');
 submit.id='saveReport';title.oninput=notes.oninput=()=>{title.setCustomValidity('');notes.setCustomValidity('')};
 modal('匯出調查報告',el('p','caption','範圍　'+ids.map(sidName).join('、')),el('label','','報告標題',title),
    el('label','','調查備註',notes),el('label','','輸出格式',format),
    it.pack?el('label','check',include,'按目前情報包重新比對，附上命中及證據'):null,
    el('p','caption','只包括所選階段，保留告警及證據摘要。最多列出 100 項告警、100 項跨階段線索、首 150 筆事件及 250 個封包配對結果。包含敏感欄位，沒有原始封包內容。'),
    box('dialogFoot',button('取消',closeModal),submit))
}
function compact(s){
 const n=span('hClip',s);n.title=s||'';return n
}
function cell(...items){return el('td','',...items)}
function selectSession(s){
 const input=el('input');input.type='checkbox';input.value=s.id;input.checked=hist.chosen.has(s.id);input.setAttribute('aria-label','選取 S'+s.id);
 input.onchange=()=>{
   if(input.checked){
     if(hist.chosen.size>=20){input.checked=false;notify('每份報告最多選取 20 個工作階段。',true);return}
     hist.chosen.add(s.id)
   }else hist.chosen.delete(s.id);
   input.closest('tr').classList.toggle('checked',input.checked);historyControls()
 };
 return input
}
function sessionDetails(s){
 modal('工作階段 S'+s.id,pairs([['記錄',s.label],['來源',originNames[s.origin]],['同機範圍',s.scope||'未指定'],
  ['首次事件',precise(s.first_us)],['最後事件',precise(s.last_us)],['存入時間',precise(s.saved_us)],
  ['版本',s.version],['記錄',num(s.events)+' 筆事件　'+num(s.alerts)+' 項告警'],['告警已抑制',s.alerts-s.active],
  ['覆蓋',s.limited?'受限，請查閱統計':s.kind==='packet'?'沒有核心丟包統計':'未標示遺失'],
  ['配對',s.kind==='packet'?s.matched+' 個單一候選　'+s.ambiguous+' 個有歧義　'+(s.events-s.matched-s.ambiguous)+' 個未配對':null],
  ['備註',s.note],['記錄 SHA-256',s.digest]]),
   el('p','caption','重開時間線時會按目前規則及例外重新分析。歷史搜尋和調查報告保留封存時的告警。'),
   box('dialogFoot',button('關閉',closeModal),s.inspected?button('程序信譽',()=>{closeModal();openReview(s.id)},'','shieldCheck'):null,button('重開記錄',()=>{closeModal();restoreHistory({sid:s.id})},'primary','folder')))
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
 const state=s.kind==='packet'?button(num(s.matched)+' / '+num(s.events)+' 候選',()=>sessionSearch(s,'packet'),'text linkedCount'):
  s.alerts?button(num(s.active)+' 待覆核',()=>sessionSearch(s,'alert'),'text') :span('caption','—');
 const controls=box('actionRow',button('',()=>sessionSearch(s),'iconBtn','search','搜尋此工作階段'),button('重開',()=>restoreHistory({sid:s.id}),'hRestore','folder'));
 tr.append(cell(selectSession(s)),cell(key),cell(box('stack',label,span('caption ellip',origin))),
   cell(span('hType '+s.kind,icon(s.kind==='packet'?'packet':s.kind==='basic'?'network':'list',15),modeNames[s.kind])),
   cell(box('stack',span('mono',iso(s.first_us).slice(0,19)),span('caption',s.limited?'覆蓋受限':'歷時 '+((s.last_us-s.first_us)/1000000).toFixed(2)+' 秒'))),
   cell(num(s.events)),cell(box('actionRow',state,s.peak?badge(s.peak):null)),cell(controls));
 return tr
}
function detailHistory(e){
 const foot=box('dialogFoot',button('關閉',closeModal));
 if(e.peer_sid)foot.append(button('配對證據',()=>{closeModal();restoreHistory({sid:e.peer_sid,seq:e.peer_seq})},'','network'));
 foot.append(button(e.rule?'重播告警':'定位記錄',()=>{closeModal();restoreHistory(e)},'primary','arrow'));
 modal(sidName(e.sid)+'　'+(e.rule||'#'+e.seq),pairs([['來源',e.label],['時間',precise(e.ts)],['操作',e.event],['摘要',e.detail+(e.clipped?'…':'')],
    ['程序',e.image],['PID',e.pid],['建立識別值',e.birth],['分數',e.score],['處理',e.disposition],['配對',pairNames[e.pairing]],
    ['候選程序',e.peer_image],['候選 PID',e.peer_pid],['配對依據',pairReasons[e.reason]],['資料來源',pairMethods[e.method]],
    ['來源記錄',e.peer_sid?'S'+e.peer_sid+' #'+e.peer_seq:null],['時間差',e.delta_us!=null?num(e.delta_us)+' µs':null]]),foot)
}
function searchRow(e){
 const tr=el('tr');tr.dataset.sid=e.sid;tr.dataset.seq=e.seq??'';
 const actor=e.image||e.peer_image,pid=e.pid??e.peer_pid;
 const group=span('hType',dot(e.category),category(e.category)[0]);
 const detail=button('',()=>detailHistory(e),'hLabel');detail.append(compact(e.detail||e.event));
 const tag=e.rule?badge(e.score):e.pairing?span('hStatus '+e.pairing,pairNames[e.pairing]):span('caption',e.proto||'—');
 tr.append(cell(box('stack',span('mono',sidName(e.sid)),span('caption',e.rule||'#'+e.seq))),
   cell(box('stack',span('mono',time(e.ts)),span('caption',iso(e.ts).slice(0,10)))),cell(group),
   cell(box('stack',compact(actor||'—'),span('caption',pid!=null?(e.peer_sid?'候選 PID ':'PID ')+pid:''))),
   cell(box('stack',detail,span('caption ellip',e.rule?(e.disposition==='active'?'待覆核':'已抑制'):e.event))),
   cell(tag),cell(button('定位',()=>restoreHistory(e),'hRestore','arrow')));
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
    cell(box('stack',span('mono',iso(p.first_us).slice(0,19)),span('caption','至 '+iso(p.last_us).slice(0,19)))),
    cell(button('查看記錄',()=>pivotSearch(p),'hRestore','arrow')));
 return tr
}
function renderHistory(){
 const d=hist.result,tab=hist.tab,host=$('historyTable');
 for(const b of $$('#historyTabs [data-tab]'))toggle(b,b.dataset.tab===tab);
 show('hSearch',tab==='search');show('hRelated',tab==='related');
 const scope=tab==='search'&&hist.pivot?box('hPivot',span('ellip',(hist.scope.length?hist.scope.map(sidName).join('、'):'全部階段')+'　/　'+pivots[hist.pivot.kind]+'　'+hist.pivot.value),
  button('移除範圍',()=>{hist.pivot=null;hist.scope=[];historyFetch(0)},'text','x')):null;
 show('historyScope',!!scope);$('historyScope').replaceChildren(...(scope?[scope]:[]));
 const range=d.total?num(d.offset+1)+' – '+num(d.offset+d.items.length)+' / '+num(d.total):'0';
 setText('historyRange',range+(tab==='sessions'?' 個工作階段　·　'+(d.sqlite?'SQLite '+d.sqlite:'未建立資料庫'):tab==='related'?' 項線索　·　'+(hist.chosen.size?'已選階段':'全部階段'):' 筆結果　·　最新在前'));
 host.scrollTop=0;
 if(!d.items.length){
   if(tab==='sessions')host.replaceChildren(empty('歷史庫尚未有記錄','按「存入目前記錄」，或在開始監察時選擇儲存。SQLite 檔只在首次儲存時建立。','database'));
   else if(tab==='related')host.replaceChildren(empty('未找到重複指標','選取至少兩份不同來源，或取消選取以比較全部工作階段。','network'));
   else host.replaceChildren(empty('未有符合條件的記錄','請檢查時間、類別及進階條件。','search'));
   return
 }
 const [labels,row]=tab==='sessions'?[['','ID','工作階段','模式','開始時間 (HKT)','事件','告警／配對','操作'],sessionRow]:
   tab==='related'?[['關聯欄位','相同值','不同來源','命中','首次及最後出現 (HKT)','調查'],relatedRow]:
    [['記錄','時間 (HKT)','類別','程序','目標或操作','風險／配對','調查'],searchRow];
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
