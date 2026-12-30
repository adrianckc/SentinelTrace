'use strict';
// File access is always mediated by a native file picker or verified PID + birth.
const rep={tab:'check',result:null,selected:null,offset:0,total:0,rules:null,requested:false,
 current:0,reviewed:0};
const sigLabels={trusted:'本機信任',unsigned:'未簽署',bad_digest:'簽署摘要不符',unsupported:'格式不支援',
 untrusted:'未獲信任',distrusted:'明確不信任',expired:'已過期',malformed:'簽署格式錯誤',revoked:'已撤銷',error:'未能核實'};
const methodLabels={file:'檔案驗證',catalog_sha256:'系統目錄 · SHA-256',embedded:'檔案內嵌',none:'無'};
const featureLabels={tcp:'TCP 連線',udp:'UDP 發送',dns:'DNS 查詢',file:'寫入目錄',registry:'登錄值寫入',child:'啟動子程序'};
const reasonLabels={hash_mismatch:'與指定 SHA-256 不符',bad_digest:'簽署摘要與檔案不符',signature_distrusted:'不受信任的簽署',
 signature_untrusted:'未能建立有效的信任鏈',unsigned_pe:'未簽署的 PE 檔案',signature_unknown:'未能核實簽署',
 transient_path:'位於下載或暫存目錄',double_extension:'雙重副檔名',builtin_indicator:'內置 YARA 指標',custom_match:'自訂 YARA 規則命中',
 coverage:'來源受限或身份核對不足',short:'完整觀察少於 5 秒',interrupted:'提早停止或程序退出',feature_limit:'超出特徵上限',
 alert:'有待覆核的告警',signature:'簽署未能核實',yara:'有 YARA 命中',duplicate:'已有相同程序實例或時段重疊'};
const stateLabels={learning:'累積樣本中',ready:'已完成比較',insufficient_coverage:'觀察不足'};
const labelOf=(map,key)=>Object.hasOwn(map,key)?map[key]:String(key);
const repList=()=>['profiles','baselines'].includes(rep.tab);
function reputationControls(){
 const blocked=!!hist.pending||!finished();
 for(const b of $$('#repTabs button,#repCheck button,#repFilter button,#manageYara,#repBody button'))b.disabled=blocked||b.dataset.off==='1';
 $('repPrev').disabled=blocked||!rep.offset;
 $('repNext').disabled=blocked||rep.offset+40>=rep.total;
 show('repBusy',!!hist.pending);
 $('reviewAlert').disabled=blocked
}
function reputationStatus(){
 const m=session.meta,p=m.profile;
 if(rep.current!==session.id){
   rep.current=session.id;rep.selected=null;
   if(rep.tab==='current')rep.tab='check'
 }
 const has=!!(m.inspected&&!m.error&&m.state==='done');
 if(has&&rep.reviewed!==session.id){rep.reviewed=session.id;rep.tab='current';rep.selected=null}
 show('profileBadge',has&&!!(p?.flags||p?.hits||p?.score>=60));setText('profileBadge',p?.flags||p?.hits||'!');
 show('reviewAlert',has);
 setText('reviewAlert',p?'程序信譽　'+p.score+' 分　·　YARA '+p.hits+' 項命中　·　'+(p.state==='ready'?'行為異常 '+p.flags+' 項':labelOf(stateLabels,p.state))+'　　查看分析 →':'查看程序信譽 →');
 if(page==='reputation')reputationControls()
}
function repTab(next){
 if(hist.pending||!finished())return;
 rep.tab=next;rep.offset=0;rep.selected=null;
 if(page!=='reputation')go('reputation');else reputationView(true)
}
function openReview(sid){
 rep.selected=sid;rep.tab='profiles';rep.offset=0;$('hashQuery').value='';
 go('reputation')
}
function reputationView(force=false){
 const list=repList()&&!rep.selected;
 for(const b of $$('#repTabs button'))toggle(b,b.dataset.rep===rep.tab);
 show('repCheck',rep.tab==='check');show('repFilter',list);
 setText('count','本機檔案分析　·　不會上傳檔案或雜湊');
 reputationControls();
 if(!force||hist.pending)return;
 $('reputation').scrollTop=0;
 const body=$('repBody');
 if(!finished()){
   body.replaceChildren(empty('監察進行中','收集完成後可比較行為及檢查其他程序。','pulse'));return
 }
 if(rep.tab==='check'){
   if(rep.result)return displayReview(rep.result);
   body.replaceChildren(el('section','repIntro',
     box('repMark',icon('shieldCheck',34)),el('h2','','檢查本機執行檔'),
     el('p','','選擇檔案或正在執行的程序，核對檔案身份及簽署。單次檢查不會存入歷史庫。'),
     box('repSteps',...[['file','檔案識別','SHA-256 及本機出現次數'],['shieldCheck','數碼簽署','內嵌簽署及 Windows 目錄'],['code','YARA 比對','內置規則及自訂規則']].map(([k,t,d])=>
       box('stack',icon(k,21),el('strong','',t),span('caption',d)))),
     el('p','caption','只讀取磁碟上的檔案，上限 128 MiB。檔案內容不會執行。')));
   return
 }
 if(rep.tab==='current'&&!session.meta.inspected){
   body.replaceChildren(el('section','repIntro',empty('本次記錄沒有程序信譽資料','開始監察時選擇單一程序或程序樹，並勾選檔案檢查。匯入記錄及封包不會觸發掃描。','process',
    button('開始監察',()=>capture('basic'),'primary','play'))));return
 }
 body.replaceChildren(empty('正在讀取分析…','','clock'));
 if(rep.tab==='current')return historyRequest({kind:'current_profile',id:session.id});
 if(rep.selected)return historyRequest({kind:'profile',sid:rep.selected});
 repFetch(rep.offset)
}
function repFetch(offset){
 if(hist.pending)return;
 const hash=$('hashQuery').value.trim();
 if(hash&&!/^[a-f0-9]{64}$/i.test(hash))return notify('請輸入完整的 64 位 SHA-256。',true);
 historyRequest({kind:'profiles',offset,hash,learned:rep.tab==='baselines'})
}
function reviewError(kind){
 if(kind==='inspect'){
    rep.result=null;
    $('repBody').replaceChildren(empty('檢查未完成','請檢查檔案權限、大小或程序是否仍然運行。','warning'))
 }else if(['profiles','profile','current_profile'].includes(kind)){
    $('repBody').replaceChildren(empty('無法讀取分析','請核對歷史庫及工作階段。','warning'))
 }
}
function showYaraConfig(d){
 rep.rules=d?.rules?d:null;
 toggle($('manageYara'),!!rep.rules);
 $('manageYara').replaceChildren(icon('code'),rep.rules?'YARA · 已載入 '+d.rules.count+' 條':'YARA 規則')
}
function reviewResult(kind,d){
 if(kind==='yara'){
   showYaraConfig(d);
   notify(rep.rules?'新規則將套用於下一次檢查。':'已移除自訂規則。');return true
 }
 if(kind==='profiles'){
   rep.offset=d.offset;rep.total=d.total;
   setText('repRange',d.total?(d.offset+1)+'–'+(d.offset+d.items.length)+' / '+num(d.total):'0 個階段');
   reviewList(d.items);reputationControls();return true
 }
 if(!['profile','inspect','current_profile','baseline'].includes(kind))return false;
 if(kind==='inspect')rep.result=d;
 if(kind==='baseline'&&Object.hasOwn(d,'current_summary')){
    session.meta.profile=d.current_summary;delete d.current_summary;reputationStatus()
 }
 if(kind==='baseline')notify(d.learned_us?'已加入基線樣本。':'已撤回樣本，原始記錄保留。');
 if(kind!=='inspect'&&(kind==='current_profile'||d.sid===session.meta.archive_id)){
    session.meta.profile={score:d.score,state:d.behavior.state,flags:d.behavior.total,hits:d.assessment.yara.matches.length};
    reputationStatus()
 }
 displayReview(d);reputationControls();return true
}
function reviewList(items){
 const help=rep.tab==='baselines'?'只有經確認的樣本會用於比較。同一 SHA-256 及收集模式最少需要 3 個較早、互不重疊的程序實例。':'按工作階段查看檔案證據、行為比較及樣本資格。';
 const body=$('repBody');
 body.replaceChildren(el('p','caption',help));
 if(!items.length){body.append(el('section','repIntro',empty('沒有符合的記錄','在指定程序監察時啟用檔案檢查，完成後存入本機歷史庫。','database')));return}
 const table=el('section','repRows',box('repRow repHead',...['工作階段','程序 / SHA-256','檢查時間 (HKT)','數碼簽署','檔案評分','基線'].map(t=>span('',t))));
 for(const d of items){
   const row=button('',()=>{rep.selected=d.sid;reputationView(true)},'repRow');
   row.dataset.sid=d.sid;
   row.append(span('mono','S'+d.sid),box('stack',compact(d.process.name+' · '+d.process.pid),span('mono caption',d.sha256.slice(0,16)+'…')),
    box('stack',span('',iso(d.start_us).slice(0,19)),span('caption',modeNames[d.kind])),span('',labelOf(sigLabels,d.signature)),span('',d.file_score+' 分'),span('',d.learned_us?'已加入':'—'));
   table.append(row)
 }
 body.append(table)
}
function repHeader(title,key,side){
 return box('sectionTitle',el('h2','',icon(key,18),title),side)
}
function repScore(title,value,label){
 return box('repStat',span('caption',title),el('strong','',value),span('caption',label))
}
function repDetail(name,content){return el('details','repDetail',el('summary','',name),content)}
function displayReview(d){
 const body=$('repBody'),a=d.assessment,b=d.behavior,s=a.signature,y=a.yara,proc=a.process;
 const label=proc?.name||a.path.split(/[\\/]/).pop();
 body.replaceChildren();
 if(rep.selected)body.append(button('返回列表',()=>{rep.selected=null;reputationView(true)},'text','back'));
 const top=el('section','repCard repIdentity');
 const title=box('stack',el('h2','',label),span('caption', [d.sid?'S'+d.sid:null,proc?'PID '+proc.pid:null,precise(a.scanned_us)+' HKT',bytes(a.size)].filter(Boolean).join('　·　')));
 const score=box('repGauge',el('b','',d.score),span('','/ 100'),el('small','','覆核優先分數'));
 if(d.score>=60)score.classList.add('high');else if(d.score>=25)score.classList.add('medium');
 const search=button('相同檔案',()=>{$('hashQuery').value=a.sha256;repTab('profiles')},'text','search');
 top.append(box('repFile',score,box('stack repName',title,span('mono',a.path)),search),
   box('repHash',span('','SHA-256'),span('mono',a.sha256),a.hash_match==null?null:span(a.hash_match?'tag':'tag high',a.hash_match?'相符':'不符')),
   box('repStats',
    repScore('數碼簽署',labelOf(sigLabels,s.state),s.subject||labelOf(methodLabels,s.method)),
    repScore('YARA 命中',y.matches.length+' 項',y.sets.reduce((n,z)=>n+z.count,0)+' 條規則'),
    repScore('過往相同檔案',d.prior.same_hash+' 次',d.prior.path_changed?'同一路徑的檔案有變':'本機監察記錄'),
    repScore('行為異常',!b?'未監察':b.state==='ready'?b.total+' 項':labelOf(stateLabels,b.state),b?b.samples+' 個可比較樣本':'單次檔案檢查')));
 body.append(top);
 if(d.intelligence){
   const info=d.intelligence,first=info.groups[0];
   top.append(box('repLine',span('','SHA-256 情報比對'),el('b','',first?first.id+'　·　'+first.source:'沒有命中'),
      span('caption','檢查時情報包 '+info.pack_sha256.slice(0,12))))
 }
 if(b)body.append(behaviorPanel(d));
 const signals=el('section','repCard',repHeader('評分依據','gauge',span('tag',d.score+' / 100')));
 const factors=a.signals.map(v=>[labelOf(reasonLabels,v.code),v.points]);
 if(d.path_points)factors.push(['同一路徑的檔案雜湊改變',d.path_points]);
 if(b?.points)factors.push(['行為基線異常',b.points]);
 if(!factors.length)signals.append(el('p','','本次檢查沒有加分項目。'));
 for(const [label,n] of factors)signals.append(box('repLine',span('',label),el('b','','+'+n)));
 signals.append(el('p','caption','分數上限 100。低分、獲信任簽署或沒有規則命中均不能保證檔案安全。'));
 const signature=el('section','repCard',repHeader('數碼簽署','shieldCheck',span('tag',labelOf(sigLabels,s.state))),
   pairs([['驗證方式',labelOf(methodLabels,s.method)],['簽署者',s.subject||'—'],['簽發者',s.issuer||'—'],['Windows 狀態',s.status]]),
   el('p','caption','採用 Windows 本機信任設定及快取，未查詢網上撤銷狀態。'));
 const yr=el('section','repCard',repHeader('YARA 規則','code',span('tag',y.engine)));
 for(const m of y.matches){
   const offsets=m.offsets.map(([name,pos])=>'$'+name.replace(/^\$/,'')+' @ 0x'+pos.toString(16).toUpperCase());
   yr.append(box('repHit',el('strong','mono',m.rule),span('caption',(m.source==='builtin'?'內置':'自訂')+'　'+m.tags.join(' · ')),span('caption mono',offsets.join('　'))))
 }
 if(!y.matches.length)yr.append(el('p','','已完成比對，沒有規則命中。'));
 for(const set of y.sets)yr.append(repDetail((set.source==='builtin'?'內置':'自訂')+'規則　'+set.count+' 條　'+set.warnings+' 個警告',span('mono','SHA-256　'+set.sha256)));
 body.append(box('repColumns',signals,signature),yr,repDetail('完整分析記錄 · JSON',pretty(d)));
}
function behaviorPanel(d){
 const b=d.behavior;
 const action=d.sid?button(d.learned_us?'撤回樣本':'加入基線',()=>baselinePrompt(d),d.learned_us?'':'primary',d.learned_us?'x':'check'):
 button('存入歷史庫',()=>go('history'),'text','database');
 action.id='baselineAction';
 if(d.sid&&!d.learned_us&&!d.can_learn){action.disabled=true;action.dataset.off='1'}
 const panel=el('section','repCard',repHeader('行為基線','pulse',action));
 const message=b.state==='ready'?'與 '+b.samples+' 個較早樣本比較，每個時窗 5 秒。':b.state==='learning'?
   '已找到 '+b.samples+' / '+b.minimum+' 個較早樣本。需同一 SHA-256、相同監察模式及獨立程序實例。':'本次記錄未能用於比較。';
 panel.append(el('p','',message+(d.learned_us?' 本次記錄已加入基線，僅用於較後的監察。':'')));
 if(d.blocked.length)panel.append(el('p','repAttention','未能加入基線　'+d.blocked.map(k=>labelOf(reasonLabels,k)).join('、')));
 for(const hit of b.findings){
   const reason=hit.code==='burst'?'5 秒內 '+hit.observed+' 次，超過門檻 '+hit.threshold+' 次':'首次出現　'+hit.value;
   const jump=button('事件 #'+hit.seq,()=>{
      if(!d.sid||d.sid===session.meta.archive_id)explore(null,'',hit.seq);
      else restoreHistory({sid:d.sid,seq:hit.seq})
   },'text','arrow');
   panel.append(box('repFinding',icon('warning',17),el('strong','',labelOf(featureLabels,hit.kind)),span('',reason),jump))
 }
 if(b.total>b.findings.length)panel.append(el('p','caption','只顯示首 '+b.findings.length+' 項，共 '+b.total+' 項異常。'));
 const rows=box('repMeters');
 for(const [k,label] of Object.entries(featureLabels)){
   const v=b.peaks[k]?.peak||0, t=b.thresholds.find(x=>x.kind===k);
   if(!v&&!t?.max)continue;
   const bar=span('repFill'),scale=Math.max(v,t?.threshold||0,1);
   bar.style.width=(100*v/scale)+'%';
   if(t&&v>t.threshold)bar.classList.add('over');
   rows.append(box('repMeter',span('',label),box('repTrack',bar),span('mono',String(v)),span('caption',t?'門檻 '+t.threshold:'5 秒峰值')))
 }
 panel.append(rows,el('p','caption','只分析指定根程序及直接啟動的子程序名稱。已略過 '+b.ignored+' 項未能歸屬或延遲的活動。'));
 return panel
}
function baselinePrompt(d){
 const enable=!d.learned_us;
 modal(enable?'確認正常行為':'撤回基線樣本',
  el('p','','S'+d.sid+'　'+d.assessment.process.name+'　·　'+precise(d.start_us)),
  el('p','',enable?'請先覆核檔案來源和事件。加入後，這次活動會影響較後工作階段的比較結果。':'保留封存記錄及檔案證據，重新檢視時會按其餘樣本比較。'),
  box('dialogFoot',button('取消',closeModal),button(enable?'確認加入':'確認撤回',()=>{closeModal();historyRequest({kind:'baseline',sid:d.sid,enable})},'primary')))
}
function reviewSources(m){
 if(!rep.requested)return;
 rep.requested=false;
 const input=el('input');input.type='search';input.id='repTarget';input.placeholder='搜尋程序名稱或 PID';
 const list=box('repCandidates');
 function populate(){
   const q=input.value.trim().toLowerCase();
   const found=m.processes.filter(a=>a.name.toLowerCase().includes(q)||String(a.pid).includes(q));
   if(/^\d+$/.test(q))found.sort((a,b)=>(b.pid===+q)-(a.pid===+q));
   list.replaceChildren();
   for(const a of found.slice(0,100)){
     const row=button('',()=>{closeModal();checkTarget({pid:a.pid,birth:a.birth})},'candidate');
     row.dataset.pid=a.pid;row.append(icon('process',15),span('ellip',a.name),span('caption','PID '+a.pid));list.append(row)
   }
   if(!found.length)list.append(empty('找不到程序','','search'))
 }
 input.oninput=populate;populate();
 modal('選擇要檢查的程序',input,list,el('p','caption','顯示首 100 個相符項目。選擇後只會讀取該程序的磁碟檔案。'),box('dialogFoot',button('取消',closeModal)));
 $('modal').addEventListener('close',()=>{$('modalContent').replaceChildren()},{once:true});
 input.focus()
}
function checkTarget(target){
 const expected=$('expectedHash').value.trim();
 if(expected&&!/^[a-f0-9]{64}$/i.test(expected))return notify('請輸入完整的 64 位 SHA-256。',true);
 historyRequest({kind:'inspect',target,expected})
}
function manageRules(){
 const loaded=rep.rules;
 const pick=clear=>{closeModal();historyRequest({kind:'yara',clear})};
 modal('YARA 規則',el('p','','內置 3 條規則，涵蓋無害測試標記、PE 壓縮區段及腳本特徵組合。'),
   el('p','caption','只載入可信的 UTF-8 .yar 或 .yara 檔案。上限 64 KiB、64 條規則，停用 include。自訂規則只在本次開啟期間生效。'),
   loaded?pairs([['自訂規則',loaded.name],['規則數',loaded.rules.count],['編譯警告',loaded.rules.warnings],['SHA-256',loaded.rules.sha256]]):null,
   box('dialogFoot',button('關閉',closeModal),loaded?button('移除自訂規則',()=>pick(true)):null,
    button(loaded?'更換規則':'載入規則',()=>pick(false),'primary','folder')))
}
for(const b of $$('#repTabs button'))b.onclick=()=>{$('hashQuery').value='';repTab(b.dataset.rep)};
$('inspectFile').onclick=()=>checkTarget(null);
$('inspectPid').onclick=()=>{rep.requested=true;send('sources')};
$('manageYara').onclick=manageRules;
$('reviewAlert').onclick=()=>repTab('current');
$('repPrev').onclick=()=>repFetch(Math.max(0,rep.offset-40));
$('repNext').onclick=()=>repFetch(rep.offset+40);
$('repSearch').onclick=()=>repFetch(0);
$('hashQuery').onkeydown=e=>{if(e.key==='Enter')repFetch(0)};
