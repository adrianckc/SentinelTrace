'use strict';
const rowHeight=32;
const eventColumns=[
 ['seq','#',68,r=>r.seq],['time',T('時間 (HKT)'),118,r=>time(r.time)],['name',T('程序'),153,r=>r.name||T('未核實')],
 ['pid','PID',74,r=>r.pid??'—'],['group',T('類別'),91,r=>category(r.group)[0]],['event',T('操作'),183,r=>r.event],
 ['target',T('路徑／目標'),'minmax(235px,1fr)',r=>r.target],['result',T('結果／大小'),115,r=>r.result],['score',T('風險'),67,r=>r.score||'—']
];
const packetColumns=[
 ['seq','#',72,r=>r.seq],['time',T('時間 (HKT)'),120,r=>time(r.time)],
 ['src',T('來源'),166,r=>r.src.ip||'—'],['dst',T('目的地'),166,r=>r.dst.ip||'—'],['group',T('協定'),107,r=>r.group==='DNS'?'DNS / '+r.protocol:r.group==='other'?T('其他'):r.group],
 ['length',T('長度'),80,r=>r.length],['target',T('資訊'),'minmax(285px,1fr)',r=>r.target]
];
let lens,shown,facet,selected,markOnly,follow,predicate,sortKey,direction,detailRaw,renderedKey,showFrame,renderRange,keepSeq;
const linkedColumns=[...packetColumns.slice(0,5),['pid',T('候選 PID'),96,r=>r.link?.pid??(r.link?.state==='ambiguous'?T('有歧義'):'—')],...packetColumns.slice(5)];
const columns=()=>packetMode()?(session.hasLinks?linkedColumns:packetColumns):eventColumns;
function resetExplorer(){
 lens=null;shown=[];facet='';selected=null;markOnly=false;follow=session.meta.live;
 predicate=()=>true;sortKey='seq';direction=1;detailRaw=false;renderedKey='';showFrame=null;renderRange='';keepSeq=null;
 $('query').value='';show('queryError',false);$('query').removeAttribute('aria-invalid');
 $('grid').scrollTop=0;$('grid').scrollLeft=0;
 $('detail').replaceChildren();$('detailTools').replaceChildren();
 show('menu',false)
}
function explore(scope=null,query='',seq=null){
 resetExplorer();lens=scope;
 if(query)setPredicate(query);
 keepSeq=seq;if(seq||scope)follow=false;
 go(packetMode()?'packets':'events')
}
function viewFlow(r,back='packets'){
 const key=flowKey(r);if(!key)return;
 const d=r.raw.decoded;
 explore({back,title:d.protocol+'　'+d.source+'  ↔  '+d.destination+T('　·　雙向端點'),test:x=>flowKey(x)===key},'',r.seq)
}
function setPredicate(s){
 $('query').value=s;
 try{
   const parsed=TraceQuery.compile(s);
   predicate=parsed;show('queryError',false);$('query').removeAttribute('aria-invalid');return true
 }catch(e){
   $('query').setAttribute('aria-invalid','true');
   setText('queryError',e.message+T('　保留上一次有效篩選。'));show('queryError',true);return false
 }
}
function changeQuery(s){
 if(setPredicate(s)){$('grid').scrollTop=0;refreshExplorer(true)}
}
function addQuery(q){
 let s=$('query').value.trim();
 if(s&&!/[=!<>&|]/.test(s)&&!/\b(?:contains|starts_with|ends_with|tcp|udp|dns|network|file|process|registry|packet|alert|marked|late|failed|and|or|not)\b/i.test(s))
  s='text contains '+TraceQuery.quote(s);
 changeQuery(s?'('+s+') && ('+q+')':q)
}
function setBookmark(r){
 r.marked=!r.marked;session.marked+=r.marked?1:-1;
 refreshExplorer(true)
}
function refreshHeader(){
 const host=$('columns'),cols=columns();
 host.replaceChildren(span('pinCell',icon('pin',14)));
 const sizes=['34px',...cols.map(c=>typeof c[2]==='number'?c[2]+'px':c[2])];
 $('grid').style.setProperty('--columns',sizes.join(' '));
 $('grid').style.setProperty('--minimum',34+cols.reduce((x,col)=>x+(typeof col[2]==='number'?col[2]:parseInt(col[2].slice(7),10)),0)+'px');
 for(const [key,text] of cols){
   const b=button(text,()=>{
     direction=sortKey===key?-direction:1;sortKey=key;follow=false;
     $('grid').scrollTop=0;refreshExplorer(true)
   },'column');
   b.setAttribute('role','columnheader');
   if(key===sortKey){b.append(icon(direction>0?'up':'down',13));b.setAttribute('aria-sort',direction>0?'ascending':'descending')}
   host.append(b)
 }
}
function renderRows(force=false){
 const grid=$('grid'),host=$('rows');
 if(!shown.length){grid.removeAttribute('aria-activedescendant');host.replaceChildren(empty(T('未有符合條件的記錄'),session.rows.length?T('更改篩選條件或顯示範圍。'):T('等待收集或開啟記錄。'),'filter'));return}
 const start=Math.max(0,Math.floor(grid.scrollTop/rowHeight)-6);
 const end=Math.min(shown.length,start+Math.ceil(grid.clientHeight/rowHeight)+14);
 const range=[start,end,selected?.seq].join('-');
 if(!force&&range===renderRange)return;
 renderRange=range;
 grid.removeAttribute('aria-activedescendant');
 const nodes=document.createDocumentFragment();
 for(let i=start;i<end;i++){
   const r=shown[i],line=box('gridRow');
   line.setAttribute('role','row');line.setAttribute('aria-rowindex',i+2);line.dataset.seq=r.seq;
   line.id='event-row-'+i;
   if(r===selected)grid.setAttribute('aria-activedescendant',line.id);
   line.setAttribute('aria-selected',r===selected);line.style.top=(i*rowHeight)+'px';
   if(packetMode())line.dataset.proto=r.group;
   const pin=button('',e=>{e.stopPropagation();setBookmark(r)},'pinCell'+(r.marked?' marked':''),'pin',r.marked?T('移除標記'):T('標記記錄'));
   pin.tabIndex=-1;line.append(pin);
   for(const [key,, ,get] of columns()){
     const t=get(r);
     const n=span('cell '+key);n.setAttribute('role','gridcell');
     n.title=key==='time'?precise(r.time):String(t);
     if(key==='group')n.append(dot(r.group));
     if(key==='score'&&r.score)n.append(span('scoreNum '+TraceQuery.risk(r.score),t));
     else n.append(String(t));
     if(key==='result'&&r.failed)n.classList.add('failure');
     line.append(n)
   }
   line.onclick=()=>{grid.focus({preventScroll:true});chooseRow(r,true)};
   line.oncontextmenu=e=>{e.preventDefault();chooseRow(r,true);openMenu(e,r)};
   nodes.append(line)
 }
 host.replaceChildren(nodes)
}
function chooseRow(row,manual=false){
 if(manual){follow=false;toggle($('follow'),false)}
 selected=row;renderRows(true);inspect()
}
function scrollToRow(i){
 const grid=$('grid'),top=i*rowHeight;
 if(top<grid.scrollTop)grid.scrollTop=top;
 else if(top+rowHeight>grid.scrollTop+grid.clientHeight-$('columns').offsetHeight)
  grid.scrollTop=top+rowHeight-grid.clientHeight+$('columns').offsetHeight
}
function refreshExplorer(force=false){
 const packet=packetMode(),emptyPackets=page==='packets'&&!packet;
 const old=selected,grid=$('grid');
 $('explorer').classList.toggle('noPackets',emptyPackets);
 show('packetStart',emptyPackets);
 if(emptyPackets){setText('count',num(session.rows.length)+T(' 筆記錄'));return}
 $('query').placeholder=packet?T('篩選封包，例如 udp.port == 53 || dns'):T('搜尋事件，或輸入 pid == 1001 && (dns || tcp)');
 show('lens',!!lens);
 if(lens){
   setText('lensTitle',lens.title);

   $('backFromLens').replaceChildren(icon('back'),(locale==='en'?'Back to ':T('返回'))+pageTitles[lens.back]);
   $('backFromLens').onclick=()=>{const back=lens.back;resetExplorer();go(back)}
 }
 toggle($('bookmarkOnly'),markOnly);toggle($('follow'),follow);
 $('bookmarkOnly').title=T('只看標記 (')+session.marked+')';
 const match=r=>(!lens||lens.test(r))&&(!markOnly||r.marked)&&predicate(r);
 const all=session.rows.filter(match),counts=new Map();
 for(const r of all)counts.set(r.group,(counts.get(r.group)||0)+1);
 const facets=$('facets');facets.replaceChildren();
 for(const k of ['',...session.groups.keys()]){
   const b=button('',()=>{facet=k;grid.scrollTop=0;refreshExplorer(true)},'tab');
   b.append(k?dot(k):'',k?category(k)[0]:T('全部'),span('',num(k?counts.get(k)||0:all.length)));toggle(b,facet===k);facets.append(b)
 }
 shown=facet?all.filter(r=>r.group===facet):all;
 if(sortKey==='seq'){if(direction<0)shown.reverse()}
 else{
   const get=columns().find(c=>c[0]===sortKey)?.[3];
   const value=r=>['time','score','length','pid'].includes(sortKey)?r[sortKey]??-1:get(r);
   shown.sort((a,b)=>{
     const x=value(a),y=value(b);
     return (x===y?a.seq-b.seq:x>y?1:-1)*direction
   })
 }
 setText('count',T('顯示 ')+num(shown.length)+' / '+num(session.rows.length)+(packet?T(' 個封包'):T(' 筆事件')));
 show('saveFilter',packet);
 $('saveFilter').disabled=!shown.length||!finished()||!!session.meta.error;
 grid.setAttribute('aria-rowcount',shown.length+1);
 if(force||!$('columns').children.length)refreshHeader();
 $('rows').style.height=(shown.length?shown.length*rowHeight+'px':'calc(100% - 34px)');
 if(keepSeq!=null){selected=session.bySeq.get(keepSeq)||null;keepSeq=null}
 if(follow||!shown.includes(selected))selected=(follow?shown.at(-1):shown[0])||null;
 if(selected&&(follow||old!==selected))scrollToRow(shown.indexOf(selected));
 renderRows(true);inspect(force&&old!==selected)
}
function openMenu(e,r){
 const m=$('menu');m.replaceChildren();
 function action(label,fn,key='filter'){m.append(button(label,()=>{m.hidden=true;fn()},'',key))}
 action(r.marked?T('移除標記'):T('標記記錄'),()=>setBookmark(r),'pin');
 if(identity(r.actor)){
    action(T('只看同一程序'),()=>changeQuery(actorFilter(r.actor)));
    action(T('排除此程序'),()=>addQuery('!('+actorFilter(r.actor)+')'))
 }else if(Number.isInteger(r.pid))action(T('只看此 PID'),()=>changeQuery('pid == '+r.pid));
 if(flowKey(r))action(T('追蹤雙向對話'),()=>viewFlow(r),'network');
 for(const [title,key,val] of [[T('相同操作'),'event',!packetMode()&&r.event],[T('相同路徑'),'path',r.raw.path],[T('相同機碼'),'key',r.raw.key],[T('相同網域'),'dns.name',r.query],[T('目的端口'),'port',r.dst.port]]){
   if(val)action(title+'　'+String(val).slice(0,23),()=>addQuery(key+' == '+TraceQuery.quote(val)))
 }
 action(T('清除篩選'),()=>explore(),'x');
 m.hidden=false;m.style.left=Math.max(0,Math.min(e.clientX,innerWidth-m.offsetWidth-10))+'px';
 m.style.top=Math.max(0,Math.min(e.clientY,innerHeight-m.offsetHeight-10))+'px'
}
function inspect(force=false){
 const r=selected,container=$('detail'),tools=$('detailTools');
 const key=[r?.idx,detailRaw,r?.rules.length,r?.score,r?.marked].join('/');
 if(!force&&key===renderedKey)return;
 renderedKey=key;container.replaceChildren();tools.replaceChildren();container.scrollTop=0;
 showFrame=null;
 if(!r){setText('detailTitle',T('詳細資料'));container.append(empty(T('選取一筆記錄以檢視詳情')));return}
 const v=r.raw;
 setText('detailTitle',(packetMode()?T('封包 #'):T('事件 #'))+r.seq+'　·　'+(packetMode()?r.group:r.event));
 tools.append(button(r.marked?T('已標記'):T('標記'),()=>setBookmark(r),'text'+(r.marked?' active':''),'pin'));
 if(r.link)tools.append(button(T('配對依據'),()=>pairDetail(r),'text','network'));
 if(flowKey(r))tools.append(button(T('追蹤對話'),()=>viewFlow(r),'text','network'));
 else if(identity(r.actor))tools.append(button(T('程序詳情'),()=>selectPerson(identity(r.actor)),'text','tree'));
 if(r.score)tools.append(button(T('相關告警'),()=>selectAlert(session.alerts.filter(a=>a.evidence_sequences.includes(r.seq)).sort(ranked)[0].idx),'text','shield'));
 tools.append(button(detailRaw?T('欄位'):T('原始 JSON'),()=>{detailRaw=!detailRaw;inspect(true)},'text','code'));
 if(detailRaw){container.append(pretty(v));return}
 if(packetMode()){packetDetails(r,container);return}
 const cols=box('detailCols');
 cols.append(pairs([[T('時間 (HKT)'),precise(r.time)],[T('類別'),category(r.group)[0]],[T('操作'),r.event],
  [T('結果'),r.result],[T('事件次序'),v.late?T('遲到，未作關聯分析'):null],[T('關聯規則'),r.rules.join('、')]]));
 cols.append(pairs([[T('程序'),r.name||T('未核實')],['PID',r.pid],[T('父 PID'),r.actor?.parent_pid],[T('建立識別值'),r.actor?.birth],
   [T('父程序識別值'),r.actor?.parent_birth],[T('擁有者狀態'),v.owner_status],[T('來源'),v.event.startsWith('socket_')?T('端點快照'):v.event.startsWith('etw_')?'ETW':null]]));
 cols.append(pairs([[T('目標'),r.target],[T('協定'),r.protocol],[T('本機'),v.local],[T('遠端'),v.remote],
   [T('DNS 類型'),qType(v.qtype)],[T('機碼來源'),v.key_source],[T('值名稱'),v.value_name],[T('大小'),v.bytes==null?null:v.bytes+' bytes'],
   [T('上個狀態'),v.previous?.state],[T('狀態碼'),v.status],[T('結束碼'),v.exit_code],[T('數量'),v.count]]));
 container.append(cols)
}
$('query').oninput=e=>changeQuery(e.target.value);
$('resetLens').onclick=()=>{lens=null;refreshExplorer(true)};
$('bookmarkOnly').onclick=()=>{markOnly=!markOnly;refreshExplorer(true)};
$('follow').onclick=()=>{follow=!follow;if(follow){sortKey='seq';direction=1}refreshExplorer(true)};
$('saveFilter').onclick=()=>send('save',{id:session.id,selection:shown.map(r=>r.idx).sort((a,b)=>a-b)});
$('grid').onscroll=()=>{show('menu',false);renderRows()};
$('grid').onwheel=e=>{if(e.deltaY<0){follow=false;toggle($('follow'),false)}};
$('grid').onkeydown=e=>{
 if(!shown.length)return;
 if(e.key===' '&&selected){e.preventDefault();setBookmark(selected);return}
 const n=shown.indexOf(selected),jump=Math.max(1,Math.floor(($('grid').clientHeight-34)/rowHeight)-1);
 const i={ArrowDown:n+1,ArrowUp:n-1,Home:0,End:shown.length-1,PageDown:n+jump,PageUp:n-jump}[e.key];
 if(!Number.isInteger(i))return;
 e.preventDefault();const target=Math.min(shown.length-1,Math.max(0,i));scrollToRow(target);chooseRow(shown[target],true)
};
$('splitter').onpointerdown=e=>{
 const bar=$('splitter'),area=$('gridArea');bar.setPointerCapture(e.pointerId);
 bar.onpointermove=v=>{
  const rect=area.getBoundingClientRect(),h=Math.max(110,Math.min(rect.height-125,rect.bottom-v.clientY-4));
  area.style.setProperty('--details',h+'px');renderRows(true)
 };
 bar.onlostpointercapture=()=>{bar.onpointermove=null}
};
$('splitter').ondblclick=()=>{$('gridArea').style.removeProperty('--details');renderRows(true)};
document.addEventListener('pointerdown',e=>{if(!$('menu').contains(e.target))show('menu',false)});

function describeHeight(){
 const h=$('gridArea').clientHeight;
 if(h)$('splitter').setAttribute('aria-valuenow',Math.round(100*$('inspector').offsetHeight/h));
}
new ResizeObserver(describeHeight).observe($('inspector'));
$('splitter').onkeydown=e=>{
 if(!['ArrowUp','ArrowDown','Home'].includes(e.key))return;
 e.preventDefault();
 if(e.key==='Home'){$('splitter').ondblclick();return}
 const area=$('gridArea'),h=$('inspector').offsetHeight+(e.key==='ArrowUp'?24:-24);
 area.style.setProperty('--details',Math.max(115,Math.min(area.clientHeight-115,h))+'px');
 renderRows(true);
};
