'use strict';
let byOrder=true;
const modeNames={basic:'程序及網絡',timeline:'完整時間線',packet:'封包分析',idle:'未載入',file:'讀取檔案'};
function metric(title,value,note,key,action,c=''){
 const b=button('',action,'metric '+c);
 b.append(box('metricLabel',icon(key,18),title),el('strong','',value),span('caption',note));
 return b
}
function histogram(){
 const s=session,host=$('chart'),total=s.rows.length;
 toggle($('byOrder'),byOrder);toggle($('byTime'),!byOrder);
 if(!total){host.replaceChildren(empty(busy()?'等待首筆記錄':'未有活動記錄','','pulse'));setText('chartCaption','');return}
 const order=byOrder||s.low===s.high;
 const requested=Math.min(total,Math.min(64,Math.max(12,Math.floor(host.clientWidth/12))));
 const bins=order?Math.ceil(total/Math.ceil(total/requested)):requested;
 const slots=Array.from({length:bins},()=>({n:0,items:new Map()}));
 const duration=Math.max(1,s.high-s.low+1);
 // A single long quiet interval can hide the activity in a short trace.
 // Mark the break explicitly and keep each visible time bucket selectable.
 let gap=null;
 if(!order&&total>=12){
   const t=s.rows.map(r=>r.time).sort((a,b)=>a-b);
   for(let i=1;i<t.length;i++){
     const delta=t[i]-t[i-1];
     if(delta>duration*.55&&duration-delta>bins){
       const retained=2*(duration-delta)/(bins-2);
       gap={a:t[i-1],b:t[i],skip:delta-retained,quiet:delta};break
     }
   }
 }
 const step=order?Math.ceil(total/bins):(duration-(gap?.skip||0))/bins;
 const start=order?1:s.low;
 const compact=t=>gap&&t>=gap.b?t-gap.skip:t;
 const expand=t=>gap&&t>gap.a?t+gap.skip:t;
 for(const r of s.rows){
  const slot=slots[Math.min(bins-1,Math.max(0,Math.floor(((order?r.seq:compact(r.time))-start)/step)))];
  if(!slot)continue;
  slot.n++;slot.items.set(r.group,(slot.items.get(r.group)||0)+1)
 }
 const max=Math.max(...slots.map(s=>s.n));
 const tick=Math.ceil(max/4),periods=Math.ceil(max/tick),top=tick*periods;
 const chart=box('hist'),w=host.clientWidth||600,h=Math.max(100,host.clientHeight||150);
 const x=top>=1000?44:30,bottom=h-24,dx=(w-x-4)/bins,scale=(bottom-12)/top;
 const plot=svg('svg',{width:w,height:h,role:'img','aria-label':order?'按序號排列的記錄量':'按時間排列的記錄量'});
 function label(px,y,text,side){
   const t=svg('text',{x:px,y,'text-anchor':side,fill:'#6a7c90','font-size':11.5});
   t.textContent=text;plot.append(t)
 }
 for(let i=0;i<=periods;i++){
   const y=bottom-i*tick*scale;
   label(x-9,y+4,num(i*tick),'end');
   plot.append(svg('path',{d:'M'+x+' '+y+' H'+(w-3),stroke:'#dee6ef','stroke-dasharray':i?'3 3':'0'}))
 }
 const labelFor=t=>order?'#'+num(t):time(t);
 const labels=Math.min(bins-1,Math.floor((w-52)/(order?64:104)));
 for(let i=0;i<=labels;i++){
   const f=labels?i/labels:0;
   const t=start+f*(step*bins-1);
   if(i&&i<labels&&gap&&t>gap.a&&t<gap.b-gap.skip)continue;
   label(x+dx*bins*f,bottom+18,labelFor(order?Math.min(total,Math.round(t)):Math.round(expand(t))),!i?'start':i===labels?'end':'middle')
 }
 if(gap){
   const gx=x+dx*((gap.a-start)/step+1);
   plot.append(svg('path',{d:'M'+(gx-3)+' 9v'+(bottom-9)+'m6 0V9',stroke:'#9caebd','stroke-dasharray':'4 4'}))
 }
 slots.forEach((slot,i)=>{
   if(!slot.n)return;
   const left=x+i*dx,lower=start+i*step,upper=start+(i+1)*step;
   const before=gap&&lower<=gap.a;
   const at=Math.ceil(expand(lower)),through=Math.min(order?total:s.high,before?Math.min(gap.a,Math.ceil(upper)-1):Math.ceil(expand(upper))-1);
   let y=bottom;
   const marks=svg('g',{});
   const range=labelFor(at)+(at===through?'':' – '+labelFor(through));
   for(const k of s.groups.keys()){
     const n=slot.items.get(k);if(!n)continue;
     const ht=n*scale;y-=ht;
     marks.append(svg('rect',{x:left+Math.min(2,dx*.1),y,width:Math.max(1,dx*.80),height:Math.max(.85,ht),rx:1.6,fill:category(k)[1]}))
   }
   const hit=svg('rect',{x:left,y:0,width:dx,height:bottom,fill:'transparent',class:'hit'});
   hit.onpointermove=e=>{
      const tip=$('tip');tip.replaceChildren(el('strong','',range));
      for(const [k,n] of slot.items)tip.append(box('',dot(k),category(k)[0]+'　'+num(n)));
      tip.hidden=false;tip.style.left=Math.min(innerWidth-tip.offsetWidth-10,e.clientX+10)+'px';
      tip.style.top=Math.min(innerHeight-tip.offsetHeight-10,e.clientY+12)+'px'
   };
   hit.onpointerleave=()=>show('tip',false);
   hit.onclick=()=>{
      show('tip',false);
      const prop=order?'seq':'time';
      explore({title:'活動範圍　'+range,test:r=>r[prop]>=at&&r[prop]<=through,back:'overview'})
   };
   marks.append(hit);plot.append(marks)
 });
 chart.append(plot);host.replaceChildren(chart);
 const date=iso(s.low).slice(0,10),end=iso(s.high);
 setText('chartCaption',date+'　'+time(s.low)+' — '+(date===end.slice(0,10)?time(s.high):end)+' HKT'+
   (gap?'　·　虛線縮短 '+(gap.quiet/1e6).toFixed(3)+' 秒空檔':order&&!byOrder?'　同一時間，按序號顯示':'')+'　·　點選長條篩選')
}
function distribution(){
 const s=session,total=s.rows.length,entries=[...s.groups].sort((a,b)=>b[1]-a[1]);
 const ring=svg('svg',{viewBox:'0 0 124 124',role:'img','aria-label':'記錄比例'});
 let offset=0;
 ring.append(svg('circle',{cx:62,cy:62,r:52,fill:'none',stroke:'#ecf1f7','stroke-width':13}));
 const legend=$('legend');legend.replaceChildren();
 for(const [key,n] of entries){
   const p=100*n/total,[name,color]=category(key),pick=()=>explore({title:name+'　·　'+num(n),test:r=>r.group===key,back:'overview'});
   const part=svg('circle',{cx:62,cy:62,r:52,pathLength:100,fill:'none',stroke:color,'stroke-width':13,
    'stroke-dasharray':Math.max(.025,p-(entries.length>1?Math.min(.45,p*.1):0))+' 100','stroke-dashoffset':-offset,
    transform:'rotate(-90 62 62)',class:'arc'});
   part.onclick=pick;offset+=p;ring.append(part);
   const b=button('',pick,'legendItem');b.append(dot(key),span('',name),el('strong','',num(n)),span('caption',p.toFixed(1)+'%'));legend.append(b)
 }
 if(!total)legend.append(span('caption','未有記錄'));
 $('donut').replaceChildren(ring,box('donutText',el('strong','',num(total)),span('caption',packetMode()?'封包':'事件')))
}
function barRows(items,holder,packet){
 const target=$(holder);target.replaceChildren();
 if(!items.length){target.append(empty(packet?'未有可解碼的對話':'未有可核實身份的程序','','network'));return}
 for(const a of items.slice(0,5)){
  const bar=span('barFill');bar.style.width=(a.count*100/items[0].count)+'%';
  const b=button('',()=>packet?viewFlow(a.first,'overview'):selectPerson(a.key),'rankRow');
  const title=packet?(a.first.raw.decoded.source+' ↔ '+a.first.raw.decoded.destination):scalar(a.actor.name);
  b.title=title;
  b.append(span('ellip',title),span('caption',packet?a.first.protocol:'PID '+a.actor.pid),span('barLine',bar),el('strong','',num(a.count)));
  target.append(b)
 }
}
function dashboard(){
 const s=session,n=s.rows.length,packet=packetMode(),det=s.meta.kind==='timeline';
 const metrics=$('metrics'),first=$('topAlerts'),more=$('allAlerts'),right=$('allProcesses');
 const list=()=>explore();
 metrics.replaceChildren();
 show('allAlerts',true);show('allProcesses',true);
 setText('activityTitle',packet?'封包活動':'事件活動');
 setText('distTitle',packet?'協定分佈':'事件分佈');
 setText('rightReportTitle',packet?'活躍對話':'活躍程序');
 if(packet){
   metrics.append(metric('封包總數',num(n),num(s.decoded)+' 個已解碼','packet',list),
     s.hasLinks?metric('單一候選',num(s.matched),num(s.ambiguous)+' 有歧義　·　'+num(n-s.matched-s.ambiguous)+' 未配對','process',()=>explore(null,'pairing == matched')):
       metric('已擷取資料',bytes(s.traffic),n?'平均 '+bytes(Math.round(s.traffic/n)):'等待資料','export',list),
     metric('雙向對話',num(s.flows.size),'按 TCP／UDP 端點分組','network',list),
     metric('DNS 封包',num(s.groups.get('DNS')||0),'已解碼的查詢及回應','dns',()=>explore(null,'dns')));
 }else{
   const suppressed=s.alerts.length-s.alertTotal;
   metrics.append(metric('事件總數',num(n),modeNames[s.meta.kind]||'等待記錄','list',list),
     metric('已識別程序',num(s.actors.size),s.unknown?num(s.unknown)+' 筆身份未核實':'按程序建立識別值區分','process',()=>go('processes')),
     metric('網絡及 DNS',num(s.net),num(s.groups.get('network')||0)+' 網絡　·　'+num(s.groups.get('dns')||0)+' DNS','network',()=>explore(null,'network || dns')),
     metric('待覆核告警',det?num(s.alertTotal):'—',det?(s.alertTotal?'最高風險 '+s.maxRisk+' / 100':'未有待覆核告警')+
      (suppressed?'　·　已抑制 '+num(suppressed):''):'只適用於完整時間線','shield',()=>go('alerts'),s.alertTotal?'attention':''))
 }
 histogram();distribution();
 first.replaceChildren();
 more.replaceChildren(det?'告警中心':packet?'封包分析':'事件檢視器',icon('arrow'));
 more.onclick=()=>det?go('alerts'):list();
 right.replaceChildren(packet?'封包分析':'程序樹',icon('arrow'));
 right.onclick=()=>packet?list():go('processes');
 setText('mainReportTitle',det?'優先覆核':packet?'最近封包':'最近事件');
 if(det){
   const pending=s.alerts.filter(a=>a.disposition==='active').sort(ranked).slice(0,4);
   for(const a of pending){
     const row=button('',()=>selectAlert(a.idx),'alertRow');row.title=a.title;
     row.append(badge(a.score),box('stack',span('ellip',a.title),span('caption ellip',a.rule_id+'　·　'+a.actor.name+'  ('+a.actor.pid+')')),
       span('mono caption',time(a.event_unix_us).slice(0,8)),icon('next',15));first.append(row)
   }
   if(!pending.length)first.append(empty('未有待覆核告警','請同時核對收集狀態和規則覆蓋範圍。','shieldCheck'))
 }else{
   for(const r of s.rows.slice(-4).reverse()){
     const b=button('',()=>explore(null,'',r.seq),'recentRow');
     b.append(dot(r.group),span('mono caption',time(r.time)),span('ellip',packet?r.target:r.event+'　'+r.target),icon('next',15));
     first.append(b)
   }
   if(!n)first.append(empty('未有記錄','','list'))
 }
 barRows(topItems(packet?s.flows:s.actors),'topProcesses',packet)
}
$('byOrder').onclick=()=>{byOrder=true;histogram()};
$('byTime').onclick=()=>{byOrder=false;histogram()};
