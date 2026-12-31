'use strict';
const $=id=>document.getElementById(id);
const $$=(s,root=document)=>[...root.querySelectorAll(s)];
const send=(op,args={})=>window.ipc.postMessage(JSON.stringify({op,...args}));
const paths={
 plug:'M14 3v5m5-5v5M12 8h9v3a4.5 4.5 0 0 1-9 0V8zm4.5 8v1a4 4 0 0 1-4 4H9a4 4 0 0 1-4-4v-4M3 9h4v4H3zM5 6v3',
 copy:'M9 8h11v13H9zM5 16H3V3h11v2',
 radar:'M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12l9-9M13 12a1 1 0 1 1-2 0 1 1 0 1 1 2 0',
 database:'M3 6a9 3.5 0 1 0 18 0A9 3.5 0 1 0 3 6M3 6v12a9 3.5 0 0 0 18 0V6M3 12a9 3.5 0 0 0 18 0',
 dashboard:'M3 3h7v7H3z M14 3h7v11h-7z M3 14h7v7H3z M14 18h7v3h-7z',
 list:'M3 5h1M3 12h1M3 19h1M8 5h13M8 12h13M8 19h13',
 packet:'m3 7 9-5 9 5-9 5zM3 12l9 5 9-5M3 17l9 5 9-5',
 tree:'M4 3h6v5H4zM14 10h7v4h-7zM14 18h7v4h-7zM7 8v12h7M7 12h7',
 shield:'M12 2 3 5v6q0 7 9 11 9-4 9-11V5zM12 7v6m0 3v.2',
 shieldCheck:'M12 2 3 5v6q0 7 9 11 9-4 9-11V5zM8 11l3 3 5-5',
 book:'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14',
 sample:'M6 2h8l5 5v15H5V2zM13 2v6h6M9 12h6M9 16h4',
 help:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2q-2 1-2 3m0 3v.1',
 folder:'M2 7V4h7l3 3h9v4M2 7v12h17l3-9H5l-3 9',
 export:'M12 3v12m-5-5 5 5 5-5M3 14v6h18v-6',
 pause:'M7 4h3v16H7zM14 4h3v16h-3z',
 play:'M6 4v16l14-8z',stop:'M5 5h14v14H5z',arrow:'M4 12h16m-6-6 6 6-6 6',
 back:'M20 12H4l6-6m-6 6 6 6',x:'M6 6l12 12M18 6 6 18',
 search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6',
 filter:'M3 4h18l-7 9v5l-4 2v-7z',pin:'M6 3h12v18l-6-4-6 4z',
 tail:'M3 5h18M3 11h10M3 17h6M18 10v11l-4-4m4 4 4-4',
 pulse:'M2 12h5l3-8 4 16 3-8h5',refresh:'M20 9a8 8 0 1 0 0 6M20 3v6h-6',
 process:'M3 4h18v13H3zM8 21h8m-4 0v-4M6 8l3 2-3 2M12 12h3',
 file:'M5 2h9l5 5v15H5zM14 2v6h5M9 12h6m-6 4h4',
 registry:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 network:'M2 5h8v6H2zM14 13h8v6h-8zM6 11v5h8M10 8h8v5',
 dns:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
 gauge:'M3 17a10 10 0 1 1 18 0M12 14l5-6M6 10l1 1m5-6v1M4 17h16',
 up:'m6 14 6-6 6 6',down:'m6 10 6 6 6-6',next:'m9 6 6 6-6 6',
 check:'m4 12 5 5L20 6',code:'M7 6l-5 6 5 6m10-12 5 6-5 6M14 4l-4 16',
 clock:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M12 6v6l4 2',
 warning:'M12 3 2 21h20zM12 9v5m0 3v.1',trash:'M4 6h16M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
};
function svg(tag,attrs){
 const n=document.createElementNS('http://www.w3.org/2000/svg',tag);
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
 return n
}
function icon(key,size=17){
 const v=svg('svg',{width:size,height:size,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',
  'stroke-width':1.8,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'ico'});
 v.append(svg('path',{d:Object.hasOwn(paths,key)?paths[key]:paths.list}));return v
}
function el(tag,cls='',...children){
 const n=document.createElement(tag);
 if(cls)n.className=cls;
 for(const child of children)if(child!=null)n.append(child instanceof Node?child:String(child));
 return n
}
const span=(...args)=>el('span',...args);
const box=(...args)=>el('div',...args);
function button(label,fn,cls='',key='',title=''){
 const b=el('button',cls,key?icon(key):null,label);
 b.type='button';b.onclick=fn;
 if(title){b.title=title;b.setAttribute('aria-label',title)}
 return b
}
function setText(id,s){const n=$(id);if(n.textContent!==String(s))n.textContent=s}
function show(id,yes){$(id).hidden=!yes}
function toggle(b,on){b.classList.toggle('on',on);b.setAttribute('aria-pressed',!!on)}
function pretty(value){return el('pre','raw',JSON.stringify(value,null,2))}
function pairs(rows){
 const d=el('dl','pairs');
 for(const [k,v] of rows)if(v!=null&&v!=='')d.append(el('dt','',k),el('dd','',v));
 return d
}
function empty(label,note='',key='list',action=null){
 return box('empty',icon(key,28),el('strong','',label),note?span('',note):null,action)
}
let toastTimer;
function notify(s,error=false){
 if(!s)return;
 clearTimeout(toastTimer);setText('toast',s);$('toast').classList.toggle('bad',error);
 show('toast',true);toastTimer=setTimeout(()=>show('toast',false),error?7000:3400)
}
function modal(title,...contents){
 setText('modalTitle',title);$('modalContent').replaceChildren(...contents.filter(v=>v!=null));
 if(!$('modal').open)$('modal').showModal()
}
const closeModal=()=>$('modal').close();
const fmt=new Intl.NumberFormat('en-HK');
const num=n=>fmt.format(n);
const bytes=n=>n>=1048576?(n/1048576).toFixed(1)+' MiB':n>=1024?(n/1024).toFixed(1)+' KiB':num(n)+' B';
const iso=t=>{
 const d=new Date(Math.trunc(t/1000)+28800000);
 return t!=null&&Number.isFinite(d.valueOf())?d.toISOString().slice(0,23).replace('T',' '):'—'
};
const time=t=>iso(t).slice(11)||'—';
const precise=t=>iso(t)+(Number.isSafeInteger(t)?String(t%1000).padStart(3,'0'):'');
const riskNames={critical:T('嚴重'),high:T('高'),medium:T('中'),low:T('低')};
function badge(score){
 const level=TraceQuery.risk(score);
 return span('risk '+level,span('dot'),riskNames[level]+' '+score)
}
const categories={
 alert:[T('告警'),'#c34a62'],
 process:[T('程序'),'#28a69b'],network:[T('網絡'),'#5885d8'],dns:['DNS','#e5a353'],file:[T('檔案'),'#6972ce'],
 registry:[T('登錄檔'),'#c276aa'],packet:[T('封包'),'#24968e'],TCP:['TCP','#6972ce'],UDP:['UDP','#28a69b'],
 DNS:['DNS','#538bd5'],other:[T('其他'),'#8799ab']
};
const category=k=>Object.hasOwn(categories,k)?categories[k]:categories.other;
function dot(k){const d=span('dot');d.style.background=category(k)[1];return d}
const qType=n=>Number.isInteger(n)?({1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',33:'SRV',65:'HTTPS'}[n]||n):'';
const flags=n=>['FIN','SYN','RST','PSH','ACK','URG','ECE','CWR'].filter((_,i)=>n&(1<<i)).join(', ');
const scalar=x=>['number','string'].includes(typeof x)?String(x):'';
const identity=a=>a&&Number.isInteger(a.pid)&&typeof a.birth==='string'&&/^(?:seq:)?[1-9]\d{0,19}$/.test(a.birth)?a.pid+'/'+a.birth:null;
const flowKey=r=>r.raw.decoded?JSON.stringify([r.protocol,...[r.raw.decoded.source,r.raw.decoded.destination].sort()]):null;
const actorFilter=a=>'pid == '+a.pid+' && birth == '+TraceQuery.quote(a.birth);
function packetInfo(d){
 if(!d)return T('未解碼 · 查看原始位元組');
 if(d.dns)return (d.dns.response?T('回應'):T('查詢'))+'  '+qType(d.dns.qtype)+'  '+d.dns.name+'  ·  ID 0x'+d.dns.id.toString(16).padStart(4,'0');
 const ports=[d.source,d.destination].map(e=>TraceQuery.endpoint(e).port).join(' → ');
 return ports+(d.tcp_flags?'  ['+flags(d.tcp_flags)+']':'')+'  Len='+d.payload_bytes
}
function record(v,idx){
 const event=v.event,actor=v.actor,packet=event==='packet',d=packet?v.decoded:null;
 const inbound=event==='etw_tcp_accept'||event==='etw_udp_receive';
 const from=inbound?v.remote:v.local,to=inbound?v.local:v.remote;
 const src=TraceQuery.endpoint(d?.source??from),dst=TraceQuery.endpoint(d?.destination??to);
 const protocol=scalar(d?.protocol??v.protocol)||(event.startsWith('etw_tcp')?'TCP':event.startsWith('etw_udp')?'UDP':'');
 const pid=actor?.pid??v.pid,name=scalar(actor?.name),query=scalar(v.query??d?.dns?.name);
 const target=packet?packetInfo(d):scalar(v.path)||[scalar(v.key),scalar(v.value_name)].filter(Boolean).join('  ·  ')||
   (query?query+'  '+qType(v.qtype):[scalar(from),scalar(to)].filter(Boolean).join(event.startsWith('socket_')||event==='etw_tcp_disconnect'?' ↔ ':' → '))||
   (name?name+'  ·  PID '+pid:'—');
 const failed=Number.isFinite(v.status)&&v.status!==0;
 const result=v.state??(v.status!=null?(failed?'0x'+v.status.toString(16).toUpperCase():T('成功')):
   v.exit_code!=null?'Exit '+v.exit_code:v.bytes!=null?bytes(v.bytes):v.late?T('遲到'):'—');
 const group=packet?(d?.dns?'DNS':protocol||'other'):v.category;
 return {idx,raw:v,seq:v.sequence,time:v.event_unix_us,event,category:v.category,actor,pid,name,src,dst,protocol,
  query,target,group,result:scalar(result),length:packet?v.original:v.bytes,failed,marked:false,
  score:0,rules:[],techniques:[],dispositions:[],search:[event,v.category,category(group)[0],name,pid,actor?.birth,
   protocol,d?.source,d?.destination,target,result].map(scalar).join(' ').toLowerCase()}
}
let session;
function newSession(id){
 session={id,meta:{state:'starting'},offset:0,rows:[],bySeq:new Map(),alerts:[],actors:new Map(),
  stats:{},detect:{},header:{},groups:new Map(),flows:new Map(),low:Infinity,high:-Infinity,
  traffic:0,packets:0,decoded:0,marked:0,alertTotal:0,maxRisk:0,net:0,unknown:0,saved:false,unsaved:false}
}
newSession(0);
const busy=()=>!['done','error'].includes(session.meta.state);
const packetMode=()=>session.meta.kind==='packet';
const finished=()=>!busy()&&session.offset===session.meta.size;
const isDemo=()=>session.meta.demo;
function ingest(v){
 const s=session,idx=s.offset++;
 if(v.event==='alert'){
   const a={...v,idx};s.alerts.push(a);
   if(a.disposition==='active'){s.alertTotal++;s.maxRisk=Math.max(s.maxRisk,a.score)}
   for(const seq of a.evidence_sequences){
     const r=s.bySeq.get(seq);
     if(!r)continue;
     r.score=Math.max(r.score,a.score);
     for(const [list,item] of [[r.rules,a.rule_id],[r.techniques,a.technique_id],[r.dispositions,a.disposition]])
       if(!list.includes(item)){list.push(item);r.search+=' '+item.toLowerCase()}
   }
   const person=s.actors.get(identity(a.actor));
   if(person)person.alerts.push(a);
   return
 }
 if(v.event==='detection_stats'){s.detect=v;return}
 if(v.event.endsWith('_stats')){s.stats=v;return}
 if(v.event.endsWith('_start')&&v.sequence==null){s.header=v;return}
 if(v.sequence==null)return;
 const r=record(v,idx);
 s.rows.push(r);s.bySeq.set(r.seq,r);
 s.groups.set(r.group,(s.groups.get(r.group)||0)+1);
 if(Number.isFinite(r.time)){s.low=Math.min(s.low,r.time);s.high=Math.max(s.high,r.time)}
 if(r.category==='network'||r.category==='dns')s.net++;
 if(v.event==='packet'){
   s.packets++;s.traffic+=v.captured;
   const key=flowKey(r);
   if(key){
     s.decoded++;
     if(!s.flows.has(key))s.flows.set(key,{key,first:r,count:0,bytes:0});
     const flow=s.flows.get(key);flow.count++;flow.bytes+=v.captured
   }
 }else{
   const key=identity(r.actor);
   if(key){
     if(!s.actors.has(key))s.actors.set(key,{key,actor:r.actor,first:r,last:r,count:0,groups:new Map(),alerts:[],ended:false});
     const item=s.actors.get(key);item.count++;item.last=r;
     item.groups.set(r.category,(item.groups.get(r.category)||0)+1);
     if(['process_exit','process_gone'].includes(r.event))item.ended=true
   }else s.unknown++
 }
}
const ranked=(a,b)=>(a.disposition==='active'?0:1)-(b.disposition==='active'?0:1)||b.score-a.score||b.trigger_sequence-a.trigger_sequence;
const topItems=map=>[...map.values()].sort((a,b)=>b.count-a.count);
