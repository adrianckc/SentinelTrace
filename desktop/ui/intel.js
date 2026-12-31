'use strict';
// The renderer edits a draft. Only a successful native compile replaces the
// active pack. Live and archived results always carry the pack fingerprint.
const it={pack:null,now:null,past:null,tab:'now',selected:null,dirty:false,timer:null,pn:-1,
 next:null,action:'',changed:true};
const intelKinds={ip:T('IP 位址'),cidr:T('CIDR 網段'),domain:T('網域'),sha256:'SHA-256',image:T('程序檔名'),file:T('檔案路徑'),registry:T('登錄機碼')};
const priorities={informational:T('資訊'),low:T('低'),medium:T('中'),high:T('高'),critical:T('嚴重')};
const isHitTab=()=>it.tab==='now'||it.tab==='past';
const intelBusy=()=>!!hist.pending||!finished();
const newPack=()=>({schema:'sentineltrace.intel.v1',indicators:[],rules:[]});
const itStatus=x=>!x.enabled?'disabled':x.expires_unix_s!=null&&x.expires_unix_s*1000<=Date.now()?'expired':'active';
const itStateLabel={disabled:T('已停用'),expired:T('已過期'),active:T('啟用中')};
const itKind=k=>k==='sigma'?'Sigma':intelKinds[k];
const intelTime=s=>s?iso(s*1000000).slice(0,19)+' HKT':T('無期限');
const itMark=x=>span('itMark '+itStatus(x),itStateLabel[itStatus(x)]);
const itPriority=x=>span('itLevel '+x.level,span('dot'),priorities[x.level]);
const itId=(name,node)=>{node.id=name;return node};
const itAction=(op,params={})=>{
 if(intelBusy())return;
 const action={op,...params};
 if(new TextEncoder().encode(JSON.stringify(action)).length>500*1024){intelError(T('情報包過大，請減少內容。'));return}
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
 show('intelAlerts',!!n);setText('intelAlerts',T('情報命中 ')+num(n)+' →');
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
   box.textContent=T('語法通過　·　')+d.rule.category+(c?.eligible===0?T('　·　沒有適用事件'):d.preview?T('　·　本次 ')+num(c.eligible)+T(' 項適用事件命中 ')+num(d.preview.total)+T(' 次，資料不足 ')+num(d.preview.stats.unknown_evaluations)+T(' 次'):T('　·　目前沒有可試跑的記錄'));
   return
 }
 if(d.op==='update'){
   const next=it.next;it.next=null;it.pack=d.pack;it.dirty=d.modified&&!!d.pack;it.past=null;
   if($('modal').open)closeModal();
   intelBegin(true);intelTab(next?.tab||'now',next?.id);
   notify(!it.pack?T('已清空本視窗的情報包'):it.dirty?T('已套用至本視窗。按「另存情報包」可保留修改。'):T('情報包已載入，正在比對。'))
 }
 if(d.op==='save'){it.dirty=false;intelView(true);notify(T('已另存情報包'))}
 if(d.op==='hunt'){
   it.past=d.result;intelTab('past')
 }
 if(d.op==='export'){
   const tab=d.result.sessions?'past':'now';
   it[tab]={...d.result,done:true};it.changed=true;intelControls();
   if(page==='intelligence')intelView();
   notify(T('已按目前情報包重新比對及匯出 ')+num(d.result.total)+T(' 次命中'))
 }
}
function itApply(doc,tab,id){
 it.next={tab,id};
 itAction('apply',{document:doc})
}
function itLoad(){
 const choose=merge=>{closeModal();itAction('load',{merge})};
 const actions=box('dialogFoot',button(T('取消'),closeModal),button(T('載入教學示例'),()=>{closeModal();itAction('example')},'','sample'));
 if(it.pack)actions.append(itId('intelMerge',button(T('合併檔案'),()=>choose(true))));
 actions.append(itId('intelReplace',button(it.pack?T('以檔案取代'):T('選擇檔案'),()=>choose(false),'primary','folder')));
 modal(T('載入本機情報'),el('p','',T('支援本機 JSON 情報包、CSV 指標清單或一條 Sigma YAML 規則。合併如遇重複項目，會保留原有情報包。')),
   el('p','caption',T('CSV 必須有標題列，最少包括 id、kind、value、source、confidence 和 level。可參考 Example-ioc.csv。')),
   el('p','caption',T('教學示例包含 localhost 和測試網段。這些指標只用作測試，載入示例會取代本視窗的情報包。')),
   it.dirty?el('p','itNote warn',T('有未另存的修改。取代前可先取消，再按「另存情報包」。')):null,actions)
}
function itInfo(){
 const p=it.pack;
 if(!p)return;
 const clear=button(T('移除情報包'),()=>modal(T('移除情報包'),el('p','',T('會清除本視窗內的情報和未另存修改。已儲存的檔案及歷史庫會保留。')),
   box('dialogFoot',button(T('取消'),closeModal),itId('itConfirmClear',button(T('確認移除'),()=>itApply(newPack(),'now'),'danger')))),'','trash');
 clear.id='itClear';
 modal(T('情報包資料'),pairs([['IOC',p.document.indicators.length+T(' 項')],['Sigma',p.rules.length+T(' 條')],[T('載入時已過期'),p.expired],[T('已停用'),p.disabled],
    ['SHA-256',span('mono',p.pack_sha256)]]),
    el('p','caption',T('雜湊按正規化後的情報包計算。每次比對以開始時的期限為準。情報包只在本視窗生效，關閉前請另存修改。')),
    box('dialogFoot',clear,button(T('完成'),closeModal,'primary')))
}
function itFilter(){
 const select=$('intelFilter');
 select.replaceChildren();
 const opts=isHitTab()?{all:T('全部命中'),ioc:T('只看 IOC'),sigma:T('只看 Sigma'),high:T('高或嚴重')}:{all:T('全部狀態'),active:T('啟用中'),disabled:T('已停用'),...(it.tab==='ioc'?{expired:T('已過期')}:{})};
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
 setText('intelCount',num(list.length)+' / '+num(all.length)+(isHitTab()?T(' 組'):T(' 項')));
 host.replaceChildren();
 const index=list.findIndex(x=>x.id===it.selected);
 const [pn,slice]=subset(list,index,it.pn,n=>{it.pn=n;it.selected=null;host.scrollTop=0;itList()},host);
 it.pn=pn;
 const active=slice.find(x=>x.id===it.selected)||slice[0],previous=it.selected;
 it.selected=active?.id||null;
 for(const x of slice){
   const b=button('',()=>{it.selected=x.id;itList();$('intelDetail').scrollTop=0},'item');
   b.dataset.intelId=x.id;
   b.append(box('itemHead',span('itType',itKind(x.kind)),itPriority(x),span('caption',isHitTab()?num(x.count)+T(' 次'):itMark(x))),
     el('strong','ellip',x.title),span('caption ellip',x.category||x.source,'　·　',x.id));
   b.title=x.title;toggle(b,x===active);host.append(b)
 }
 if(!slice.length)host.append(empty(all.length?T('沒有相符項目'):T('沒有項目'),'','search'));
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
 const drop=()=>modal(T('移除這一項'),el('p','',T('只移除本視窗內的 ')+x.id+T('，原有情報檔案不會改動。')),
    box('dialogFoot',button(T('取消'),closeModal),itId('itConfirmDrop',button(T('確認移除'),()=>update(true),'danger'))));
 const actions=box('itTools',
   itId('itEdit',button(T('編輯'),()=>tab==='sigma'?itSigma(x):itIoc(x),'primary','code')),
   itId('itEnable',button(x.enabled?T('停用'):T('啟用'),()=>update(false))),
   itId('itDrop',button(T('移除'),drop,'text remove','trash')));
 for(const b of $$('button',actions))b.dataset.write='';
 return actions
}
function itLocate(s){
 if(s.event==='inspection'){
   if(s.sid)openReview(s.sid);else repTab('current')
 }else if(s.sid)restoreHistory(s);
 else if(session.bySeq.has(s.seq))explore(null,'',s.seq);
 else notify(T('畫面尚未收到這項事件，請先恢復或等待載入。'),true)
}
function itDetail(x,total){
 const host=$('intelDetail'),hits=isHitTab(),d=it[it.tab];
 host.replaceChildren();
 if(!x){
   const msg=total?T('請調整搜尋或篩選條件。'):hits?T('只可判斷已收集和支援的欄位。'):T('新增一項，或從「載入」合併其他情報。');
   host.append(empty(total?T('沒有相符項目'):hits?T('沒有命中'):T('清單是空的'),msg,total?'search':'radar'));
   return
 }
 const sigma=x.kind==='sigma';
 const top=box('itHead',box('itFacts',span('itType',itKind(x.kind)),itPriority(x),hits?span('caption',num(x.count)+T(' 次命中')):itMark(x)));
 if(hits)top.append(button(T('查看')+(sigma?T('規則'):T('指標')),()=>intelTab(sigma?'sigma':'ioc',x.id),'text','arrow'));
 host.append(top,el('h2','',x.title),span('caption mono',x.id));
 const detail=[[T('來源'),x.source],[T('可信度'),x.confidence==null?null:x.confidence+T(' / 100　·　來源提供')]];
 if(sigma)detail.push([T('事件類別'),x.category],[T('標籤'),x.tags?.join('　')],[T('規則 SHA-256'),span('mono',x.rule_sha256||x.sha256)]);
 else {
   detail.push([T('有效至'),intelTime(x.expires_unix_s)],[T('比對'),x.kind==='cidr'?T('網段內的 IP'):x.include_subdomains?T('網域及子網域'):T('精確數值')]);
   if(x.note)detail.push([T('備註'),x.note])
 }
 if(hits&&Object.keys(x.sessions).length)detail.push([T('工作階段'),Object.entries(x.sessions).map(([n,c])=>'S'+n+' × '+c).join('　')]);
 host.append(pairs(detail));
 if(!hits){
   if(sigma&&x.enabled&&it.now?.rule_coverage){
     const c=it.now.rule_coverage[x.index];
     host.append(el('p','itNote'+(!c.eligible||c.unknown?' warn':''),c.eligible?T('目前記錄有 ')+num(c.eligible)+T(' 項適用事件，命中 ')+num(c.hits)+T(' 次，資料不足 ')+num(c.unknown)+T(' 次。'):T('目前記錄沒有適用於這條規則的事件。')))
   }
   host.append(itManage(x));
   if(sigma)host.append(box('itSection',el('h3','','Sigma YAML')),el('pre','',it.pack.document.rules[x.index].yaml));
   return
 }
 host.append(box('itSection itLine',el('h3','',T('命中證據')),span('caption',T('首 ')+x.samples.length+' / '+num(x.count)+T(' 次　·　HKT'))));
 for(const s of x.samples){
   const loc=(s.sid?'S'+s.sid+' ':'')+(s.seq?'#'+s.seq:'SHA-256');
   const b=button('',()=>itLocate(s),'itEv');
   b.append(span('itSeq',loc),box('stack',span('mono',s.event+(s.pid!=null?' · PID '+s.pid:'')),span('caption',s.field+'　'+(s.observed||T('否定條件成立')))),
     span('mono',time(s.ts)),icon('arrow',15));
   b.title=precise(s.ts)+' HKT　'+s.observed;
   b.dataset.seq=s.seq||'hash';b.disabled=!!s.sid&&intelBusy()||!s.seq&&intelBusy();
   if(s.sid||!s.seq)b.dataset.write='';
   host.append(b)
 }
 if(d?.group_count>d.groups.length)host.append(el('p','itNote warn',T('已按優先級列出首 ')+d.groups.length+T(' 組，共 ')+num(d.group_count)+T(' 組。')));
 host.append(el('p','caption',T('命中供人工覆核，沒有改動告警分數或基線。相同事件可命中多項情報。')))
}
function intelView(force=false){
 intelControls();
 if(!force&&!it.changed)return;
 it.changed=false;
 const p=it.pack,hits=isHitTab(),d=it[it.tab],past=it.tab==='past';
 for(const b of $$('#intelTabs button'))toggle(b,b.dataset.it===it.tab);
 const add=$('intelAdd');
 add.replaceChildren(icon(it.tab==='ioc'?'radar':'code'),it.tab==='ioc'?T('新增 IOC'):T('新增規則'));
 const start=$('intelStart');start.replaceChildren();
 show('intelPackBar',!!p);
 if(p){
   const items=p.document.indicators;
   const active=items.filter(x=>itStatus(x)==='active').length;
   const expired=items.filter(x=>itStatus(x)==='expired').length;
   $('intelPack').replaceChildren(icon('shieldCheck'),(it.dirty?T('未另存　'):'')+active+' IOC　·　'+p.active_rules+' Sigma　·　'+p.pack_sha256.slice(0,8));
   const scope=past&&d?d.sessions.map(x=>'S'+x.sid).join('、')+'　':'';
   let status=hits?'':T('已過期 ')+expired+T('　·　已停用 ')+p.disabled;
   if(hits&&d?.stats){
     const s=d.stats;
     status=scope+(!past&&!d.done?T('比對中　'):'')+num(s.events)+T(' 項事件　·　')+num(d.total)+T(' 次命中　·　資料不足 ')+num(s.unknown_evaluations)+T(' 次')+(s.source_limited?T('　·　來源受限'):'')+(s.undecoded_packets?T('　·　未解碼 ')+num(s.undecoded_packets):'');
     $('intelStatus').title=T('判定期限時間　')+intelTime(d.as_of_unix_s)+T('　·　檔案分析 ')+s.inspections+T(' 份')
   }else $('intelStatus').title='';
   setText('intelStatus',status)
 }
 if(!p){
   const demo=itId('intelExample',button(T('載入教學示例'),()=>itAction('example'),'primary','sample'));
   start.append(empty(T('載入或建立本機情報包'),T('使用已核對的 IOC 和 Sigma 規則比對目前記錄。教學示例只包含無害的測試條件。'),'radar',
     box('actionRow',demo,button(T('新增 IOC'),()=>itIoc(),'','radar'),button(T('編寫 Sigma'),()=>itSigma(),'','code'))))
 }else if(past&&!d)start.append(empty(T('選擇歷史記錄'),T('在歷史調查勾選 1 至 20 個工作階段，再按「情報比對」。'),'database',button(T('前往歷史調查'),()=>go('history'),'primary','database')));
 else if(hits&&!d?.stats){
   const error=d?.error||session.meta.error;
   start.append(empty(error?T('未能完成比對'):session.meta.kind==='idle'?T('尚未載入記錄'):T('正在比對'),error||T('開啟記錄或開始監察後會自動分析。'),error?'warning':'radar'))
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
 const value=itInput('iocValue',x?.value),source=itInput('iocSource',x?.source||T('本機覆核'));
 const confidence=itInput('iocConfidence',x?.confidence??70,'number');
 confidence.min=0;confidence.max=100;confidence.step=1;
 const level=itSelect('iocLevel',priorities,x?.level||'medium');
 const expiry=itInput('iocExpiry',x?.expires_unix_s?iso(x.expires_unix_s*1000000).slice(0,19).replace(' ','T'):'','datetime-local');
 expiry.step=1;
 const sub=itInput('iocSub',!!x?.include_subdomains,'checkbox'),enabled=itInput('iocEnabled',x?.enabled??true,'checkbox'),note=itInput('iocNote',x?.note);
 const subLabel=el('label','check',sub,T('包括子網域'));
 const update=()=>{
   subLabel.hidden=kind.value!=='domain';
   value.placeholder={domain:'example.test',ip:'192.0.2.10',cidr:'192.0.2.0/24',image:'example.exe',file:'C:\\Lab\\example.txt',registry:'HKCU\\Software\\Example',sha256:T('64 位十六進制 SHA-256')}[kind.value]
 };
 kind.onchange=update;update();
 const editor=box('itEditor',box('itForm',el('label','',T('類別'),kind),el('label','',T('編號'),id),
   el('label','wide',T('指標值'),value),el('label','',T('來源'),source),el('label','',T('可信度（0 至 100）'),confidence),
   el('label','',T('覆核優先級'),level),el('label','',T('有效至（HKT，留空不設期限）'),expiry),
   el('label','wide',T('備註'),note),el('label','check',enabled,T('啟用此指標')),subLabel),itValidation());
 const submit=itId('iocApply',button(T('套用至本視窗'),()=>{
    if(!value.value.trim()||!id.value.trim()||!source.value.trim())return intelError(T('請填寫指標值、編號及來源。'));
    if(!confidence.value||!confidence.checkValidity())return intelError(T('可信度只接受 0 至 100 的整數。'));
    const end=expiry.value?Date.parse(expiry.value+'+08:00')/1000:null;
    if(!expiry.checkValidity()||end!==null&&(!Number.isSafeInteger(end)||end<1))return intelError(T('請輸入有效的香港日期和時間。'));
    const entry={kind:kind.value,id:id.value.trim(),value:value.value.trim(),source:source.value.trim(),confidence:Number(confidence.value),level:level.value,
      include_subdomains:kind.value==='domain'&&sub.checked,enabled:enabled.checked,expires_unix_s:end,note:note.value.trim()};
    doc.indicators[slot]=entry;
    itApply(doc,'ioc',entry.id)
 },'primary','check'));
 editor.append(box('dialogFoot',button(T('取消'),closeModal),submit));
 modal(x?T('編輯 IOC'):T('新增 IOC'),editor);value.focus()
}
const itTemplates={
 dns_query:[T('本機 DNS 查詢'),"    QueryName: localhost\n    QueryType: [1, 28]"],
 network_connection:[T('環回 TCP 連線'),"    DestinationIp|cidr: '127.0.0.0/8'\n    Protocol: TCP\n    Initiated: true"],
 process_creation:[T('程序啟動'),"    Image: 'python.exe'"],
 process_snapshot:[T('程序快照'),"    Image|endswith: '.exe'"],
 process_termination:[T('程序結束'),"    Image: 'python.exe'"],
 file_event:[T('教學檔案寫入'),"    EventType: file_write\n    TargetFilename|endswith: '.txt'"],
 registry_set:[T('教學機碼寫入'),"    TargetObject|endswith: '\\SentinelTraceLab\\TestLabel'\n    Status: 0"],
 registry_event:[T('教學機碼存取'),"    Key|endswith: '\\SentinelTraceLab'"],
 packet:[T('DNS 封包'),"    DestinationPort: 53\n    Response: false"]
};
function itSigma(x=null){
 const doc=structuredClone(it.pack?.document||newPack());
 const slot=x?.index??doc.rules.length;
 const uid=x?.id||crypto.randomUUID();
 const template=k=>'title: '+itTemplates[k][0]+'\nid: '+uid+T('\nstatus: test\nauthor: 本機覆核\nlogsource:\n')+(k==='packet'?'':'  product: windows\n')+'  category: '+k+'\ndetection:\n  selection:\n'+itTemplates[k][1]+'\n  condition: selection\nlevel: low\n';
 const templates=itSelect('sigmaTemplates',{'':T('選擇範本'),...Object.fromEntries(Object.entries(itTemplates).map(([k,[t]])=>[k,t+'　·　'+k]))},'');
 const code=itId('sigmaYaml',el('textarea'));
 code.setAttribute('aria-label','Sigma YAML');code.spellcheck=false;code.autocomplete='off';
 code.value=x?doc.rules[x.index].yaml:template('dns_query');
 const enabled=itInput('sigmaEnabled',x?.enabled??true,'checkbox');
 const info=itValidation();
 code.oninput=()=>{info.textContent=''};
 code.onkeydown=e=>{
   if(e.key==='Tab'&&!e.shiftKey){e.preventDefault();code.setRangeText('  ',code.selectionStart,code.selectionEnd,'end');code.oninput()}
 };
 const paste=button(T('插入範本'),()=>{
   if(!templates.value)return intelError(T('請先選擇範本。'));
   if(code.value.trim()!==template('dns_query').trim()&&paste.dataset.ready!=='yes'){
     paste.dataset.ready='yes';paste.textContent=T('確認取代草稿');return
   }
   code.value=template(templates.value);code.oninput();paste.dataset.ready='';paste.textContent=T('插入範本');code.focus()
 });
 templates.onchange=()=>{paste.dataset.ready='';paste.textContent=T('插入範本')};
 const validate=itId('sigmaTest',button(T('驗證及試跑'),()=>{info.className='itNote';info.textContent=T('正在比對目前記錄…');itAction('test',{yaml:code.value})},'','play'));
 const apply=itId('sigmaApply',button(T('套用至本視窗'),()=>{
    doc.rules[slot]={enabled:enabled.checked,yaml:code.value};
    const id=code.value.match(/^id:\s*['"]?([a-zA-Z0-9_.-]+)/m)?.[1];
    itApply(doc,'sigma',id)
 },'primary','check'));
 const editor=box('itEditor',box('itLine',templates,paste),code,
   el('details','',el('summary','',T('欄位及條件支援範圍')),
    el('p','',T('Image 只有檔名。ProcessId、EventType 按事件提供。沒有命令列。缺失的欄位不會因 not 而命中。')),
    el('p','',T('網絡　SourceIp / SourcePort / DestinationIp / DestinationPort / Protocol / Initiated / Status')),
    el('p','',T('DNS　QueryName / QueryType　·　封包另有 Response 及兩端位址、端口、協定，沒有程序欄位。')),
    el('p','',T('檔案　TargetFilename / Bytes　·　登錄檔　Key / ValueName / TargetObject / Status')),
    el('p','',T('條件　and / or / not / 1 of / all of / ( )　·　修飾符　contains / startswith / endswith / cased / cidr / all'))),
   info,box('dialogFoot',el('label','check',enabled,T('啟用此規則')),span('',''),button(T('取消'),closeModal),validate,apply));
 modal(x?T('編輯 Sigma 規則'):T('新增 Sigma 規則'),editor);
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
