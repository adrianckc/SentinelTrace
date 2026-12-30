'use strict';
// The renderer edits a draft. Only a successful native compile replaces the
// active pack. Live and archived results always carry the pack fingerprint.
const it={pack:null,now:null,past:null,tab:'now',selected:null,dirty:false,timer:null,pn:-1,
 next:null,action:'',changed:true};
const intelKinds={ip:'IP 位址',cidr:'CIDR 網段',domain:'網域',sha256:'SHA-256',image:'程序檔名',file:'檔案路徑',registry:'登錄機碼'};
const priorities={informational:'資訊',low:'低',medium:'中',high:'高',critical:'嚴重'};
const isHitTab=()=>it.tab==='now'||it.tab==='past';
const intelBusy=()=>!!hist.pending||!finished();
const newPack=()=>({schema:'sentineltrace.intel.v1',indicators:[],rules:[]});
const itStatus=x=>!x.enabled?'disabled':x.expires_unix_s!=null&&x.expires_unix_s*1000<=Date.now()?'expired':'active';
const itStateLabel={disabled:'已停用',expired:'已過期',active:'啟用中'};
const itKind=k=>k==='sigma'?'Sigma':intelKinds[k];
const intelTime=s=>s?iso(s*1000000).slice(0,19)+' HKT':'無期限';
const itMark=x=>span('itMark '+itStatus(x),itStateLabel[itStatus(x)]);
const itPriority=x=>span('itLevel '+x.level,span('dot'),priorities[x.level]);
const itId=(name,node)=>{node.id=name;return node};
const itAction=(op,params={})=>{
 if(intelBusy())return;
 const action={op,...params};
 if(new TextEncoder().encode(JSON.stringify(action)).length>500*1024){intelError('情報包過大，請減少內容。');return}
 it.action=op;
 historyRequest({kind:'intel',action})
};
function intelBegin(reset=false){
 clearTimeout(it.timer);it.now=null;it.changed=true;
 if(it.tab==='now'){it.selected=null;it.pn=-1}
 if(it.pack&&session.id&&session.meta.kind!=='idle')send('intel_poll',{id:session.id,hash:it.pack.pack_sha256,reset});
 intelControls()
}
function intelReceipt(m){
 if(m.id!==session.id||m.hash!==it.pack?.pack_sha256||!m.data)return;
 const d=m.data;
 if(d.stats||d.error){
   it.now=d;it.changed=true;intelControls();
   if(page==='intelligence'&&(it.tab==='now'||it.tab==='sigma')&&!paused)intelView()
 }
 if(!d.done){
   clearTimeout(it.timer);
   it.timer=setTimeout(()=>send('intel_poll',{id:m.id,hash:m.hash}),270)
 }
}
function intelControls(){
 const busy=intelBusy(),n=it.now?.total||0,h=it[it.tab];
 show('intelBadge',n>0);setText('intelBadge',n>999?'999+':n);
 show('intelAlerts',!!n);setText('intelAlerts','情報命中 '+num(n)+' →');
 show('intelHistory',!!it.pack&&!!hist.chosen.size);
 $('intelHistory').disabled=busy;
 for(const id of ['intelImport','intelSave','intelAdd','intelPack','intelRerun','intelExport'])$(id).disabled=busy;
 $('intelSave').disabled=busy||!it.pack;
 show('intelExport',isHitTab()&&!!h?.stats);
 $('intelExport').disabled=busy||it.tab==='now'&&!h?.done;
 show('intelRerun',isHitTab()&&!!it.pack&&(it.tab==='now'?!!session.offset&& !session.meta.error:!!it.past));
 for(const b of $$('#intelStart button,#intelDetail [data-write],.itEditor button,.itEditor textarea,.itEditor select,.itEditor input'))b.disabled=busy;
}
function intelTab(t,id=null){
 it.tab=t;it.pn=-1;it.selected=id;it.changed=true;
 $('intelQuery').value='';$('intelFilter').replaceChildren();
 if(page!=='intelligence')go('intelligence');else intelView(true);
 $('intelList').scrollTop=0;$('intelDetail').scrollTop=0;
 if(id)$('intelList').querySelector('.on')?.scrollIntoView({block:'nearest'})
}
function intelError(message){
 it.next=null;
 const msg=$('intelValidation');
 if(msg&&$('modal').open){msg.className='itNote bad';msg.textContent=message}
 else notify(message,true)
}
function intelResult(d){
 if(d.op==='test'){
   const box=$('intelValidation');if(!box||!$('modal').open)return;
   const c=d.preview?.rule_coverage[0];
   box.className='itNote pass';
   box.textContent='語法通過　·　'+d.rule.category+(c?.eligible===0?'　·　沒有適用事件':d.preview?'　·　本次 '+num(c.eligible)+' 項適用事件命中 '+num(d.preview.total)+' 次，資料不足 '+num(d.preview.stats.unknown_evaluations)+' 次':'　·　目前沒有可試跑的記錄');
   return
 }
 if(d.op==='update'){
   const next=it.next;it.next=null;it.pack=d.pack;it.dirty=d.modified&&!!d.pack;it.past=null;
   if($('modal').open)closeModal();
   intelBegin(true);intelTab(next?.tab||'now',next?.id);
   notify(!it.pack?'已清空本視窗的情報包':it.dirty?'已套用至本視窗。按「另存情報包」可保留修改。':'情報包已載入，正在比對。')
 }
 if(d.op==='save'){it.dirty=false;intelView(true);notify('已另存情報包')}
 if(d.op==='hunt'){
   it.past=d.result;intelTab('past')
 }
 if(d.op==='export'){
   const tab=d.result.sessions?'past':'now';
   it[tab]={...d.result,done:true};it.changed=true;intelControls();
   if(page==='intelligence')intelView();
   notify('已按目前情報包重新比對及匯出 '+num(d.result.total)+' 次命中')
 }
}
function itApply(doc,tab,id){
 it.next={tab,id};
 itAction('apply',{document:doc})
}
function itLoad(){
 const choose=merge=>{closeModal();itAction('load',{merge})};
 const actions=box('dialogFoot',button('取消',closeModal),button('載入教學示例',()=>{closeModal();itAction('example')},'','sample'));
 if(it.pack)actions.append(itId('intelMerge',button('合併檔案',()=>choose(true))));
 actions.append(itId('intelReplace',button(it.pack?'以檔案取代':'選擇檔案',()=>choose(false),'primary','folder')));
 modal('載入本機情報',el('p','','支援本機 JSON 情報包、CSV 指標清單或一條 Sigma YAML 規則。合併如遇重複項目，會保留原有情報包。'),
   el('p','caption','CSV 必須有標題列，最少包括 id、kind、value、source、confidence 和 level。可參考 Example-ioc.csv。'),
   el('p','caption','教學示例包含 localhost 和測試網段。這些指標只用作測試，載入示例會取代本視窗的情報包。'),
   it.dirty?el('p','itNote warn','有未另存的修改。取代前可先取消，再按「另存情報包」。'):null,actions)
}
function itInfo(){
 const p=it.pack;
 if(!p)return;
 const clear=button('移除情報包',()=>modal('移除情報包',el('p','','會清除本視窗內的情報和未另存修改。已儲存的檔案及歷史庫會保留。'),
   box('dialogFoot',button('取消',closeModal),itId('itConfirmClear',button('確認移除',()=>itApply(newPack(),'now'),'danger')))),'','trash');
 clear.id='itClear';
 modal('情報包資料',pairs([['IOC',p.document.indicators.length+' 項'],['Sigma',p.rules.length+' 條'],['載入時已過期',p.expired],['已停用',p.disabled],
    ['SHA-256',span('mono',p.pack_sha256)]]),
    el('p','caption','雜湊按正規化後的情報包計算。每次比對以開始時的期限為準。情報包只在本視窗生效，關閉前請另存修改。'),
    box('dialogFoot',clear,button('完成',closeModal,'primary')))
}
function itFilter(){
 const select=$('intelFilter');
 select.replaceChildren();
 const opts=isHitTab()?{all:'全部命中',ioc:'只看 IOC',sigma:'只看 Sigma',high:'高或嚴重'}:{all:'全部狀態',active:'啟用中',disabled:'已停用',...(it.tab==='ioc'?{expired:'已過期'}:{})};
 for(const [key,text] of Object.entries(opts))select.add(new Option(text,key))
}
function itRecords(){
 if(!it.pack)return [];
 if(it.tab==='ioc')return it.pack.document.indicators.map((x,index)=>({...x,index,title:x.value}));
 if(it.tab==='sigma')return it.pack.rules.map((x,index)=>({...x,index,kind:'sigma'}));
 return it[it.tab]?.groups||[]
}
function itList(){
 const host=$('intelList'),filter=$('intelFilter').value,q=$('intelQuery').value.toLowerCase().trim();
 const all=itRecords();
 const list=all.filter(x=>(!q||[x.id,x.source,x.title,itKind(x.kind),x.category,x.note,...(x.tags||[])].join(' ').toLowerCase().includes(q))&&
    (filter==='all'||(filter==='ioc'?x.kind!=='sigma':filter==='sigma'?x.kind==='sigma':filter==='high'?['high','critical'].includes(x.level):itStatus(x)===filter)));
 setText('intelCount',num(list.length)+' / '+num(all.length)+(isHitTab()?' 組':' 項'));
 host.replaceChildren();
 const index=list.findIndex(x=>x.id===it.selected);
 const [pn,slice]=subset(list,index,it.pn,n=>{it.pn=n;it.selected=null;host.scrollTop=0;itList()},host);
 it.pn=pn;
 const active=slice.find(x=>x.id===it.selected)||slice[0],previous=it.selected;
 it.selected=active?.id||null;
 for(const x of slice){
   const b=button('',()=>{it.selected=x.id;itList();$('intelDetail').scrollTop=0},'item');
   b.dataset.intelId=x.id;
   b.append(box('itemHead',span('itType',itKind(x.kind)),itPriority(x),span('caption',isHitTab()?num(x.count)+' 次':itMark(x))),
     el('strong','ellip',x.title),span('caption ellip',x.category||x.source,'　·　',x.id));
   b.title=x.title;toggle(b,x===active);host.append(b)
 }
 if(!slice.length)host.append(empty(all.length?'沒有相符項目':'沒有項目','','search'));
 itDetail(active,all.length);
 if(previous!==it.selected)$('intelDetail').scrollTop=0;
 intelControls()
}
function itManage(x){
 const tab=x.kind==='sigma'?'sigma':'ioc';
 const group=tab==='sigma'?'rules':'indicators';
 const update=remove=>{
   const doc=structuredClone(it.pack.document);
   if(remove)doc[group].splice(x.index,1);
   else doc[group][x.index].enabled=!x.enabled;
   itApply(doc,tab,remove?null:x.id)
 };
 const drop=()=>modal('移除這一項',el('p','','只移除本視窗內的 '+x.id+'，原有情報檔案不會改動。'),
    box('dialogFoot',button('取消',closeModal),itId('itConfirmDrop',button('確認移除',()=>update(true),'danger'))));
 const actions=box('itTools',
   itId('itEdit',button('編輯',()=>tab==='sigma'?itSigma(x):itIoc(x),'primary','code')),
   itId('itEnable',button(x.enabled?'停用':'啟用',()=>update(false))),
   itId('itDrop',button('移除',drop,'text remove','trash')));
 for(const b of $$('button',actions))b.dataset.write='';
 return actions
}
function itLocate(s){
 if(s.event==='inspection'){
   if(s.sid)openReview(s.sid);else repTab('current')
 }else if(s.sid)restoreHistory(s);
 else if(session.bySeq.has(s.seq))explore(null,'',s.seq);
 else notify('畫面尚未收到這項事件，請先恢復或等待載入。',true)
}
function itDetail(x,total){
 const host=$('intelDetail'),hits=isHitTab(),d=it[it.tab];
 host.replaceChildren();
 if(!x){
   const msg=total?'請調整搜尋或篩選條件。':hits?'只可判斷已收集和支援的欄位。':'新增一項，或從「載入」合併其他情報。';
   host.append(empty(total?'沒有相符項目':hits?'沒有命中':'清單是空的',msg,total?'search':'radar'));
   return
 }
 const sigma=x.kind==='sigma';
 const top=box('itHead',box('itFacts',span('itType',itKind(x.kind)),itPriority(x),hits?span('caption',num(x.count)+' 次命中'):itMark(x)));
 if(hits)top.append(button('查看'+(sigma?'規則':'指標'),()=>intelTab(sigma?'sigma':'ioc',x.id),'text','arrow'));
 host.append(top,el('h2','',x.title),span('caption mono',x.id));
 const detail=[['來源',x.source],['可信度',x.confidence==null?null:x.confidence+' / 100　·　來源提供']];
 if(sigma)detail.push(['事件類別',x.category],['標籤',x.tags?.join('　')],['規則 SHA-256',span('mono',x.rule_sha256||x.sha256)]);
 else {
   detail.push(['有效至',intelTime(x.expires_unix_s)],['比對',x.kind==='cidr'?'網段內的 IP':x.include_subdomains?'網域及子網域':'精確數值']);
   if(x.note)detail.push(['備註',x.note])
 }
 if(hits&&Object.keys(x.sessions).length)detail.push(['工作階段',Object.entries(x.sessions).map(([n,c])=>'S'+n+' × '+c).join('　')]);
 host.append(pairs(detail));
 if(!hits){
   if(sigma&&x.enabled&&it.now?.rule_coverage){
     const c=it.now.rule_coverage[x.index];
     host.append(el('p','itNote'+(!c.eligible||c.unknown?' warn':''),c.eligible?'目前記錄有 '+num(c.eligible)+' 項適用事件，命中 '+num(c.hits)+' 次，資料不足 '+num(c.unknown)+' 次。':'目前記錄沒有適用於這條規則的事件。'))
   }
   host.append(itManage(x));
   if(sigma)host.append(box('itSection',el('h3','','Sigma YAML')),el('pre','',it.pack.document.rules[x.index].yaml));
   return
 }
 host.append(box('itSection itLine',el('h3','','命中證據'),span('caption','首 '+x.samples.length+' / '+num(x.count)+' 次　·　HKT')));
 for(const s of x.samples){
   const loc=(s.sid?'S'+s.sid+' ':'')+(s.seq?'#'+s.seq:'SHA-256');
   const b=button('',()=>itLocate(s),'itEv');
   b.append(span('itSeq',loc),box('stack',span('mono',s.event+(s.pid!=null?' · PID '+s.pid:'')),span('caption',s.field+'　'+(s.observed||'否定條件成立'))),
     span('mono',time(s.ts)),icon('arrow',15));
   b.title=precise(s.ts)+' HKT　'+s.observed;
   b.dataset.seq=s.seq||'hash';b.disabled=!!s.sid&&intelBusy()||!s.seq&&intelBusy();
   if(s.sid||!s.seq)b.dataset.write='';
   host.append(b)
 }
 if(d?.group_count>d.groups.length)host.append(el('p','itNote warn','已按優先級列出首 '+d.groups.length+' 組，共 '+num(d.group_count)+' 組。'));
 host.append(el('p','caption','命中供人工覆核，沒有改動告警分數或基線。相同事件可命中多項情報。'))
}
function intelView(force=false){
 intelControls();
 if(!force&&!it.changed)return;
 it.changed=false;
 const p=it.pack,hits=isHitTab(),d=it[it.tab],past=it.tab==='past';
 for(const b of $$('#intelTabs button'))toggle(b,b.dataset.it===it.tab);
 const add=$('intelAdd');
 add.replaceChildren(icon(it.tab==='ioc'?'radar':'code'),it.tab==='ioc'?'新增 IOC':'新增規則');
 const start=$('intelStart');start.replaceChildren();
 show('intelPackBar',!!p);
 if(p){
   const items=p.document.indicators;
   const active=items.filter(x=>itStatus(x)==='active').length;
   const expired=items.filter(x=>itStatus(x)==='expired').length;
   $('intelPack').replaceChildren(icon('shieldCheck'),(it.dirty?'未另存　':'')+active+' IOC　·　'+p.active_rules+' Sigma　·　'+p.pack_sha256.slice(0,8));
   const scope=past&&d?d.sessions.map(x=>'S'+x.sid).join('、')+'　':'';
   let status=hits?'':'已過期 '+expired+'　·　已停用 '+p.disabled;
   if(hits&&d?.stats){
     const s=d.stats;
     status=scope+(!past&&!d.done?'比對中　':'')+num(s.events)+' 項事件　·　'+num(d.total)+' 次命中　·　資料不足 '+num(s.unknown_evaluations)+' 次'+(s.source_limited?'　·　來源受限':'')+(s.undecoded_packets?'　·　未解碼 '+num(s.undecoded_packets):'');
     $('intelStatus').title='判定期限時間　'+intelTime(d.as_of_unix_s)+'　·　檔案分析 '+s.inspections+' 份'
   }else $('intelStatus').title='';
   setText('intelStatus',status)
 }
 if(!p){
   const demo=itId('intelExample',button('載入教學示例',()=>itAction('example'),'primary','sample'));
   start.append(empty('載入或建立本機情報包','使用已核對的 IOC 和 Sigma 規則比對目前記錄。教學示例只包含無害的測試條件。','radar',
     box('actionRow',demo,button('新增 IOC',()=>itIoc(),'','radar'),button('編寫 Sigma',()=>itSigma(),'','code'))))
 }else if(past&&!d)start.append(empty('選擇歷史記錄','在歷史調查勾選 1 至 20 個工作階段，再按「情報比對」。','database',button('前往歷史調查',()=>go('history'),'primary','database')));
 else if(hits&&!d?.stats){
   const error=d?.error||session.meta.error;
   start.append(empty(error?'未能完成比對':session.meta.kind==='idle'?'尚未載入記錄':'正在比對',error||'開啟記錄或開始監察後會自動分析。',error?'warning':'radar'))
 }
 const showList=!start.childElementCount;
 show('intelWorkspace',showList);show('intelStart',!showList);
 if(showList){if(!$('intelFilter').options.length)itFilter();itList()}
 intelControls()
}
// Editors keep the last valid pack active while a new draft is being tested.
function itSelect(id,choices,current){
 const node=itId(id,el('select'));
 for(const [key,text] of Object.entries(choices))node.add(new Option(text,key));
 node.value=current;return node
}
function itInput(id,value,type='text'){
 const node=itId(id,el('input'));node.type=type;
 if(type==='checkbox')node.checked=value;else node.value=value??'';
 return node
}
function itValidation(){return itId('intelValidation',el('p','itNote'))}
function itIoc(x=null){
 const doc=structuredClone(it.pack?.document||newPack());
 const slot=x?.index??doc.indicators.length;
 const id=itInput('iocId',x?.id||'IOC-'+crypto.randomUUID().slice(0,8));
 const kind=itSelect('iocKind',intelKinds,x?.kind||'domain');
 const value=itInput('iocValue',x?.value),source=itInput('iocSource',x?.source||'本機覆核');
 const confidence=itInput('iocConfidence',x?.confidence??70,'number');
 confidence.min=0;confidence.max=100;confidence.step=1;
 const level=itSelect('iocLevel',priorities,x?.level||'medium');
 const expiry=itInput('iocExpiry',x?.expires_unix_s?iso(x.expires_unix_s*1000000).slice(0,19).replace(' ','T'):'','datetime-local');
 expiry.step=1;
 const sub=itInput('iocSub',!!x?.include_subdomains,'checkbox'),enabled=itInput('iocEnabled',x?.enabled??true,'checkbox'),note=itInput('iocNote',x?.note);
 const subLabel=el('label','check',sub,'包括子網域');
 const update=()=>{
   subLabel.hidden=kind.value!=='domain';
   value.placeholder={domain:'example.test',ip:'192.0.2.10',cidr:'192.0.2.0/24',image:'example.exe',file:'C:\\Lab\\example.txt',registry:'HKCU\\Software\\Example',sha256:'64 位十六進制 SHA-256'}[kind.value]
 };
 kind.onchange=update;update();
 const editor=box('itEditor',box('itForm',el('label','','類別',kind),el('label','','編號',id),
   el('label','wide','指標值',value),el('label','','來源',source),el('label','','可信度（0 至 100）',confidence),
   el('label','','覆核優先級',level),el('label','','有效至（HKT，留空不設期限）',expiry),
   el('label','wide','備註',note),el('label','check',enabled,'啟用此指標'),subLabel),itValidation());
 const submit=itId('iocApply',button('套用至本視窗',()=>{
    if(!value.value.trim()||!id.value.trim()||!source.value.trim())return intelError('請填寫指標值、編號及來源。');
    if(!confidence.value||!confidence.checkValidity())return intelError('可信度只接受 0 至 100 的整數。');
    const end=expiry.value?Date.parse(expiry.value+'+08:00')/1000:null;
    if(!expiry.checkValidity()||end!==null&&(!Number.isSafeInteger(end)||end<1))return intelError('請輸入有效的香港日期和時間。');
    const entry={kind:kind.value,id:id.value.trim(),value:value.value.trim(),source:source.value.trim(),confidence:Number(confidence.value),level:level.value,
      include_subdomains:kind.value==='domain'&&sub.checked,enabled:enabled.checked,expires_unix_s:end,note:note.value.trim()};
    doc.indicators[slot]=entry;
    itApply(doc,'ioc',entry.id)
 },'primary','check'));
 editor.append(box('dialogFoot',button('取消',closeModal),submit));
 modal(x?'編輯 IOC':'新增 IOC',editor);value.focus()
}
const itTemplates={
 dns_query:['本機 DNS 查詢',"    QueryName: localhost\n    QueryType: [1, 28]"],
 network_connection:['環回 TCP 連線',"    DestinationIp|cidr: '127.0.0.0/8'\n    Protocol: TCP\n    Initiated: true"],
 process_creation:['程序啟動',"    Image: 'python.exe'"],
 process_snapshot:['程序快照',"    Image|endswith: '.exe'"],
 process_termination:['程序結束',"    Image: 'python.exe'"],
 file_event:['教學檔案寫入',"    EventType: file_write\n    TargetFilename|endswith: '.txt'"],
 registry_set:['教學機碼寫入',"    TargetObject|endswith: '\\SentinelTraceLab\\TestLabel'\n    Status: 0"],
 registry_event:['教學機碼存取',"    Key|endswith: '\\SentinelTraceLab'"],
 packet:['DNS 封包',"    DestinationPort: 53\n    Response: false"]
};
function itSigma(x=null){
 const doc=structuredClone(it.pack?.document||newPack());
 const slot=x?.index??doc.rules.length;
 const uid=x?.id||crypto.randomUUID();
 const template=k=>'title: '+itTemplates[k][0]+'\nid: '+uid+'\nstatus: test\nauthor: 本機覆核\nlogsource:\n'+(k==='packet'?'':'  product: windows\n')+'  category: '+k+'\ndetection:\n  selection:\n'+itTemplates[k][1]+'\n  condition: selection\nlevel: low\n';
 const templates=itSelect('sigmaTemplates',{'':'選擇範本',...Object.fromEntries(Object.entries(itTemplates).map(([k,[t]])=>[k,t+'　·　'+k]))},'');
 const code=itId('sigmaYaml',el('textarea'));
 code.setAttribute('aria-label','Sigma YAML');code.spellcheck=false;code.autocomplete='off';
 code.value=x?doc.rules[x.index].yaml:template('dns_query');
 const enabled=itInput('sigmaEnabled',x?.enabled??true,'checkbox');
 const info=itValidation();
 code.oninput=()=>{info.textContent=''};
 code.onkeydown=e=>{
   if(e.key==='Tab'&&!e.shiftKey){e.preventDefault();code.setRangeText('  ',code.selectionStart,code.selectionEnd,'end');code.oninput()}
 };
 const paste=button('插入範本',()=>{
   if(!templates.value)return intelError('請先選擇範本。');
   if(code.value.trim()!==template('dns_query').trim()&&paste.dataset.ready!=='yes'){
     paste.dataset.ready='yes';paste.textContent='確認取代草稿';return
   }
   code.value=template(templates.value);code.oninput();paste.dataset.ready='';paste.textContent='插入範本';code.focus()
 });
 templates.onchange=()=>{paste.dataset.ready='';paste.textContent='插入範本'};
 const validate=itId('sigmaTest',button('驗證及試跑',()=>{info.className='itNote';info.textContent='正在比對目前記錄…';itAction('test',{yaml:code.value})},'','play'));
 const apply=itId('sigmaApply',button('套用至本視窗',()=>{
    doc.rules[slot]={enabled:enabled.checked,yaml:code.value};
    const id=code.value.match(/^id:\s*['"]?([a-zA-Z0-9_.-]+)/m)?.[1];
    itApply(doc,'sigma',id)
 },'primary','check'));
 const editor=box('itEditor',box('itLine',templates,paste),code,
   el('details','',el('summary','','欄位及條件支援範圍'),
    el('p','','Image 只有檔名。ProcessId、EventType 按事件提供。沒有命令列。缺失的欄位不會因 not 而命中。'),
    el('p','','網絡　SourceIp / SourcePort / DestinationIp / DestinationPort / Protocol / Initiated / Status'),
    el('p','','DNS　QueryName / QueryType　·　封包另有 Response 及兩端位址、端口、協定，沒有程序欄位。'),
    el('p','','檔案　TargetFilename / Bytes　·　登錄檔　Key / ValueName / TargetObject / Status'),
    el('p','','條件　and / or / not / 1 of / all of / ( )　·　修飾符　contains / startswith / endswith / cased / cidr / all')),
   info,box('dialogFoot',el('label','check',enabled,'啟用此規則'),span('',''),button('取消',closeModal),validate,apply));
 modal(x?'編輯 Sigma 規則':'新增 Sigma 規則',editor);
 code.focus()
}
for(const b of $$('#intelTabs button'))b.onclick=()=>intelTab(b.dataset.it);
$('intelPack').onclick=itInfo;
$('intelImport').onclick=itLoad;
$('intelSave').onclick=()=>itAction('save');
$('intelAdd').onclick=()=>it.tab==='ioc'?itIoc():itSigma();
$('intelAlerts').onclick=()=>intelTab('now');
$('intelHistory').onclick=()=>itAction('hunt',{sessions:[...hist.chosen]});
const itSessionIds=()=>it.tab==='past'?it.past.sessions.map(s=>s.sid):[];
$('intelRerun').onclick=()=>it.tab==='past'?itAction('hunt',{sessions:itSessionIds()}):(intelBegin(true),intelView(true));
$('intelExport').onclick=()=>itAction('export',{sessions:itSessionIds()});
$('intelQuery').oninput=$('intelFilter').onchange=()=>{it.selected=null;it.pn=0;itList();$('intelList').scrollTop=0};
