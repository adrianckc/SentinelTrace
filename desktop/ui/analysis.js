'use strict';
let personKey,alertIndex,ruleId,collapsed,queuePage,treePage;
const listLimit=150;
function resetAnalysis(){
 personKey=null;alertIndex=null;collapsed=new Set();queuePage=0;treePage=0;
 $('alertState').value='all';$('level').value='all';$('alertSearch').value='';$('procSearch').value='';
 for(const id of ['tree','queue','alertDetail','processDetail'])$(id).replaceChildren()
}
function selectPerson(key){
 personKey=key;treePage=-1;collapsed.clear();$('procSearch').value='';go('processes')
}
function selectAlert(idx){
 alertIndex=idx;queuePage=-1;
 $('alertState').value='all';$('level').value='all';$('alertSearch').value='';
 go('alerts')
}
function subset(items,index,pageNo,update,target){
 if(pageNo<0)pageNo=Math.max(0,Math.floor(index/listLimit));
 const pages=Math.ceil(items.length/listLimit);
 pageNo=Math.min(Math.max(0,pages-1),pageNo);
 if(pages>1){
   const prev=button('',()=>update(pageNo-1),'iconBtn','back',T('上一頁')),next=button('',()=>update(pageNo+1),'iconBtn','arrow',T('下一頁'));
   prev.disabled=pageNo===0;next.disabled=pageNo===pages-1;
   target.append(box('pager',prev,span('caption',(pageNo+1)+' / '+pages),next))
 }
 return [pageNo,items.slice(pageNo*listLimit,(pageNo+1)*listLimit)]
}
function parents(){
 const people=session.actors,branches=new Map(),out=[],seen=new Set();
 for(const person of people.values()){
   const a=person.actor;
   const parent=a.parent_birth&&people.get(a.parent_pid+'/'+a.parent_birth);
   const key=parent&&parent!==person?parent.key:null;
   if(!branches.has(key))branches.set(key,[]);
   branches.get(key).push(person)
 }
 // A recording may lack some parents. Never infer an edge from PID alone.
 function visit(roots){
   const stack=roots.map(p=>[p,0,false]).reverse();
   while(stack.length){
     const [p,depth,hidden]=stack.pop();
     if(seen.has(p.key))continue;
     seen.add(p.key);
     const children=branches.get(p.key)||[];
     if(!hidden)out.push({p,depth,children});
     for(let j=children.length-1;j>=0;j--)stack.push([children[j],depth+1,hidden||collapsed.has(p.key)])
   }
 }
 visit(branches.get(null)||[]);
 for(const p of people.values())if(!seen.has(p.key))visit([p]);
 return out
}
function processes(){
 const tree=$('tree'),detail=$('processDetail'),s=session;
 const q=$('procSearch').value.toLowerCase().trim(),old=personKey;
 const list=parents().filter(({p})=>[p.actor.name,p.actor.pid,p.actor.birth].some(x=>scalar(x).toLowerCase().includes(q)));
 const index=list.findIndex(({p})=>p.key===personKey);
 setText('procCount',T('顯示 ')+num(list.length)+' / '+num(s.actors.size)+T(' 個程序'));
 tree.replaceChildren();
 if(!list.length){
   tree.append(empty(q?T('找不到程序'):T('沒有已核實身份的程序'),'','tree'));
   detail.replaceChildren(empty(packetMode()?T('封包檔沒有程序身份'):T('等待可核實的程序事件'),
     packetMode()?T('開啟時間線，或開始程序監察。'):T('試試其他搜尋條件，或收集完整時間線。'),'process'));return
 }
 const [pn,slice]=subset(list,index,treePage,i=>{treePage=i;personKey=null;tree.scrollTop=0;processes()},tree);
 treePage=pn;
 const active=(slice.find(({p})=>p.key===personKey)||slice[0]).p;personKey=active.key;
 for(const {p,depth,children} of slice){
   const row=box('person');row.style.paddingLeft=(12+Math.min(depth,8)*18)+'px';
   if(p.key===personKey)row.classList.add('selected');
   row.append(children.length?button('',()=>{if(!collapsed.delete(p.key))collapsed.add(p.key);processes()},'iconBtn caret',collapsed.has(p.key)?'next':'down',T('展開或收合')):span('indent'));
   const b=button('',()=>{personKey=p.key;processes()},'processRow');
   b.append(icon('process',18),span('ellip',scalar(p.actor.name)),span('mono caption',p.actor.pid),span('caption',num(p.count)));
   b.title=scalar(p.actor.name)+' · '+p.actor.birth;row.append(b);tree.append(row)
 }
 if(old!==personKey||!detail.childElementCount)detail.scrollTop=0;
 const a=active.actor,scope={title:scalar(a.name)+'　·　PID '+a.pid+'　·　'+a.birth,back:'processes',test:r=>identity(r.actor)===active.key};
 const parent=s.actors.get(a.parent_pid+'/'+a.parent_birth);
 const activeParent=parent&&parent!==active?button(scalar(parent.actor.name)+'　PID '+a.parent_pid,()=>selectPerson(parent.key),'text','tree'):a.parent_pid?String(a.parent_pid)+T('　·　未能核實父程序'):null;
 const categories=box('actionRow');
 for(const [k,count] of active.groups){
   const b=button('',()=>explore(scope,k));b.append(dot(k),category(k)[0]+'　'+num(count));categories.append(b)
 }
 detail.replaceChildren(box('sectionTitle',el('h2','big',scalar(a.name)),span('tag',active.ended?T('已觀察到結束'):T('曾出現'))),
    pairs([['PID',a.pid],[T('建立識別值'),a.birth],[T('父程序'),activeParent],[T('首次事件'),precise(active.first.time)],[T('最後事件'),precise(active.last.time)]]),
    el('h3','',num(active.count)+T(' 筆相關事件')),categories,
    box('actionRow',button(T('查看此程序事件'),()=>explore(scope),'primary','list'),
        s.meta.inspected&&finished()&&a.pid===(s.header.root_pid??s.header.pid)&&s.rows.some(r=>r.event==='process_present'&&identity(r.actor)===active.key)?
        button(T('程序信譽'),()=>repTab('current'),'','shieldCheck'):null),
    el('h3','',T('相關告警　')+active.alerts.length));
 if(!active.alerts.length)detail.append(el('p','caption',s.meta.kind==='basic'?T('快照只列出已核實的程序及端點。完整時間線提供父子關係和跨事件偵測。'):T('未有以此程序為主體的告警。')));
 for(const alert of active.alerts.slice().sort(ranked).slice(0,40)){
   const b=button('',()=>selectAlert(alert.idx),'miniRow');b.append(badge(alert.score),T(alert.title),alert.disposition==='suppressed'?T('　已抑制'):'',icon('next',14));detail.append(b)
 }
 if(active.alerts.length>40)detail.append(button(T('在告警中心查看'),()=>go('alerts'),'text','arrow'));
 if(old!==personKey)tree.querySelector('.selected')?.scrollIntoView({block:'nearest'})
}
function ruleDescription(rule){
 return box('guidance',el('h3','',T('觸發條件　·　')+rule.window_s+T(' 秒')),el('p','',T(rule.condition)),
   el('h3','',T('可能的正常用途')),el('p','',T(rule.benign)),
   el('h3','',T('覆核建議')),el('p','',T(rule.review)),
   el('h3','','MITRE ATT&CK'),el('p','',rule.technique_id+'　'+rule.technique),
   el('p','mono caption',rule.reference),el('p','caption',T('技術對照只供調查參考，無法單憑告警確認惡意行為。')))
}
function rulesView(){
 const list=$('ruleList'),detail=$('ruleDetail');
 const current=rules.find(r=>r.rule_id===ruleId)||rules[0];
 if(!current)return;
 list.replaceChildren();
 for(const rule of rules){
   const b=button('',()=>{ruleId=rule.rule_id;rulesView()},'item');
   b.append(span('ruleId',rule.rule_id+'　·　'+rule.technique_id),el('strong','',T(rule.title)));
   toggle(b,rule===current);list.append(b)
 }
 const view=button(T('查看相關告警'),()=>{$('alertSearch').value=current.rule_id;$('alertState').value='all';$('level').value='all';queuePage=0;go('alerts')},'text','shield');
 detail.replaceChildren(box('sectionTitle',span('tag',current.rule_id),view),el('h2','big',T(current.title)),ruleDescription(current));detail.scrollTop=0
}
function evidenceScope(a,seq=null){
 const refs=new Set(a.evidence_sequences);
 explore({title:a.rule_id+'　·　'+refs.size+T(' 項證據　·　觸發事件 #')+a.trigger_sequence,
   test:r=>refs.has(r.seq),back:'alerts'},'',seq)
}
function exceptionDialog(a){
 const reason=el('input');reason.id='reason';reason.maxLength=400;reason.placeholder=T('例如已驗證的排程備份，變更單編號…');
 const expiry=el('select');expiry.id='expiry';
 for(const d of [1,7,30])expiry.add(new Option(d+T(' 日'),d));
 const submit=button(T('另存例外檔案'),()=>{
   if(!reason.value.trim()||new TextEncoder().encode(reason.value.trim()).length>512){reason.setCustomValidity(T('請填寫不多於 512 bytes 的覆核原因。'));reason.reportValidity();return}
   send('exception',{id:session.id,index:a.idx,reason:reason.value.trim(),days:Number(expiry.value)});
   closeModal()
 },'primary','export');
 reason.oninput=()=>reason.setCustomValidity('');
 modal(T('建立誤報例外'),el('p','',T('以下條件須同時符合。例外會保留告警及證據，只改變覆核狀態。')),
   pairs([[T('規則'),a.rule_id],[T('程序名稱'),a.actor.name],[T('目標'),a.target],[T('最高分數'),a.score]]),
   el('label','',T('覆核原因'),reason),el('label','',T('有效期'),expiry),
   el('p','caption',T('另存一份獨立 JSON，不會自動套用。請在「誤報例外」載入檔案重新分析。')),
   box('dialogFoot',button(T('取消'),closeModal),submit));
 reason.focus()
}
function alertDetail(a,reset){
 const host=$('alertDetail'),s=session;
 if(!a){
   host.replaceChildren(empty(s.meta.kind==='timeline'?T('沒有符合條件的告警'):T('偵測需要完整時間線'),
    s.meta.kind==='timeline'?T('可試試放寬搜尋範圍，或查閱偵測規則。'):T('程序快照及封包沒有完整的跨事件證據。'),'shield',
    button(T('查看偵測規則'),()=>go('rules'),'text','book')));return
 }
 const scroll=reset?0:host.scrollTop,suppressed=a.disposition==='suppressed';
 const hadDetails=!reset&&host.querySelector('details')?.open;
 const raw=el('details','rawAlert',el('summary','',T('原始告警 JSON')),pretty(a));raw.open=!!hadDetails;
 const note=button(T('建立誤報例外'),()=>exceptionDialog(a),'','shieldCheck');note.id='newException';
 note.disabled=suppressed||!finished()||!!s.meta.error;
 const save=button(T('匯出證據'),()=>send('evidence',{id:s.id,index:a.idx}),'','export');save.id='saveEvidence';
 const view=button(T('查看全部 ')+a.evidence_sequences.length+T(' 項證據'),()=>evidenceScope(a),'primary','list');view.id='allEvidence';
 const items=box('factors');
 for(const f of a.factors){
  const nums=box('numbers');
  for(const n of f.sequences)nums.append(button('#'+n,()=>evidenceScope(a,n),'seqBtn'));
  items.append(box('factor',el('strong','','+'+f.points),span('',T(f.reason)),nums))
 }
 const meta=box('actionRow',badge(a.score),span('ruleId',a.rule_id),span('tag',a.technique_id),span('caption',suppressed?T('已抑制'):T('待覆核')));
 const proc=button(a.actor.name+'　·　PID '+a.actor.pid,()=>selectPerson(identity(a.actor)),'text','process');
 const trigger=button('#'+a.trigger_sequence,()=>evidenceScope(a,a.trigger_sequence),'text');
 const grid=pairs([[T('程序'),proc],[T('觸發時間'),precise(a.event_unix_us)+' HKT'],[T('觸發事件'),trigger],[T('目標'),a.target]]);
 host.replaceChildren(meta,el('h2','big',T(a.title)),grid,box('actionRow',view,save,note));
 if(suppressed&&a.exception)host.append(box('explanation',el('strong','',T('已按例外抑制')),
   pairs([[T('例外'),a.exception.id],[T('原因'),a.exception.reason],[T('有效至'),iso(a.exception.expires_unix_s*1e6)]])));
 host.append(el('h3','',T('風險評分　')+a.score+' / 100'),items,ruleDescription(a),raw);
 host.scrollTop=scroll
}
function alerts(){
 const queue=$('queue'),state=$('alertState').value,level=$('level').value,q=$('alertSearch').value.toLowerCase().trim();
 const list=session.alerts.filter(a=>(level==='all'||a.severity===level)&&(state==='all'||a.disposition===state)
  &&[a.rule_id,T(a.title),a.technique_id,a.technique,a.target,a.actor.name,a.actor.pid,a.exception?.reason].join(' ').toLowerCase().includes(q)).sort(ranked);
 setText('alertCount',num(list.length)+' / '+num(session.alerts.length)+T(' 項'));
 const prev=alertIndex,index=list.findIndex(a=>a.idx===alertIndex);
 queue.replaceChildren();
 const [pn,slice]=subset(list,index,queuePage,i=>{queuePage=i;alertIndex=null;queue.scrollTop=0;alerts()},queue);
 queuePage=pn;
 const active=slice.find(a=>a.idx===alertIndex)||slice[0];alertIndex=active?.idx??null;
 for(const a of slice){
  const b=button('',()=>{alertIndex=a.idx;alerts();$('alertDetail').scrollTop=0},'item');
  b.dataset.rule=a.rule_id;b.dataset.state=a.disposition;
  b.append(box('itemHead',badge(a.score),span('ruleId',a.rule_id),span('caption',a.disposition==='active'?time(a.event_unix_us):T('已抑制'))),
    el('strong','',T(a.title)),span('caption ellip',a.actor.name+'　·　PID '+a.actor.pid+'　·　'+a.technique_id));
  toggle(b,a===active);queue.append(b)
 }
 if(!slice.length)queue.append(empty(T('未有告警'),'','shield'));
 if(prev!==alertIndex)queue.querySelector('.on')?.scrollIntoView({block:'nearest'});
 alertDetail(active,prev!==alertIndex)
}
$('procSearch').oninput=()=>{treePage=0;collapsed.clear();processes()};
for(const id of ['alertSearch','alertState','level'])$(id).oninput=()=>{queuePage=0;alerts()};
