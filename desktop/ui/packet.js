'use strict';
// Only highlight offsets independently verified from the captured bytes.
// Unsupported links or extension chains still show metadata and original bytes.
function ranges(r,data){
 const v=r.raw,d=v.decoded,n=v.captured,a={frame:[0,n]};
 if(!d)return a;
 let ip=({1:14,0:4,108:4,113:16,101:0,228:0,229:0})[v.link];
 const u16=i=>data[i]*256+data[i+1];
 if(v.link===1){
   while([0x8100,0x88a8,0x9100].includes(u16(ip-2))&&ip+4<data.length)ip+=4
 }
 let transport,proto,end;
 if(data[ip]>>4===4){
   transport=ip+(data[ip]&15)*4;proto=data[ip+9];end=Math.min(n,ip+u16(ip+2));
   if(transport<ip+20||transport>end)return a
 }else if(data[ip]>>4===6){
   transport=ip+40;proto=data[ip+6];end=Math.min(n,ip+40+u16(ip+4));
   if(transport>end)return a
 }else return a;
 if(ip)a.link=[0,ip];
 a.ip=[ip,transport];
 if((d.protocol==='TCP'?6:17)!==proto||transport+8>data.length)return a;
 const payload=transport+(proto===6?(data[transport+12]>>4)*4:8);
 if(payload>end||payload<transport+(proto===6?20:8))return a;
 a.transport=[transport,payload];
 if(d.payload_bytes)a.payload=[payload,Math.min(end,payload+d.payload_bytes)];
 if(d.dns){
   const skip=proto===6?2:0;
   a.dns=[payload+skip,Math.min(end,payload+(skip?u16(payload)+2:d.payload_bytes))]
 }
 return a
}
function packetDetails(r,host){
 const v=r.raw,d=v.decoded,layers=box('layers'),right=box('byteView'),head=box('byteHead'),dump=box('hex');
 const link=({1:'Ethernet',101:'Raw IP',0:'NULL',108:'LOOP',113:'Linux SLL',228:'IPv4',229:'IPv6'})[v.link]||'Link '+v.link;
 const layer=(key,title,extra,open=false)=>{
   const block=el('details','layer'),summary=el('summary','',title);
   block.dataset.key=key;block.open=open;
   summary.onclick=()=>{showFrame.layer=key;paintBytes()};
   block.append(summary,pairs(extra));layers.append(block)
 };
 if(r.link)layers.append(pairButton(r));
 layer('frame','Frame '+r.seq+'　'+v.original+' bytes · '+link,[
   [T('時間 (HKT)'),precise(r.time)],[T('線路長度'),v.original],[T('已擷取'),v.captured],
   [T('鏈路類型'),link+' ('+v.link+')'],[T('截短'),v.captured<v.original?T('是'):T('否')]]);
 if(d){
   const ipv=r.src.ip.includes(':')?'IPv6':'IPv4';
   layer('ip',ipv+'　'+r.src.ip+' → '+r.dst.ip,[[T('來源'),r.src.ip],[T('目的地'),r.dst.ip],[T('傳輸協定'),r.protocol]]);
   layer('transport',d.protocol+'　'+r.src.port+' → '+r.dst.port+(d.tcp_flags?'　['+flags(d.tcp_flags)+']':''),[
    [T('來源端口'),r.src.port],[T('目的端口'),r.dst.port],[T('TCP 旗標'),d.tcp_flags==null?null:'0x'+d.tcp_flags.toString(16)+' '+flags(d.tcp_flags)],
    [T('有效負載'),d.payload_bytes+' bytes']],!d.dns);
   if(d.dns){
     const dns=d.dns;
     layer('dns','DNS　'+packetInfo(d),[[T('交易 ID'),dns.id],[T('查詢名稱'),dns.name],
       [T('查詢類型'),qType(dns.qtype)+' ('+dns.qtype+')'],[T('問題數目'),dns.questions],[T('回答數目'),dns.answers],[T('回應碼'),dns.response?dns.rcode:null]],true)
   }else if(d.payload_bytes)layer('payload','Data　'+d.payload_bytes+' bytes',[[T('資料'),T('本幀原始內容，未重組 TCP 串流。')]])
 }else layers.append(el('p','caption',T('此鏈路、協定或分段未能解碼。可對照右邊原始位元組。')));
 right.append(head,dump);host.append(box('packetDetail',layers,right));
 showFrame={r,layer:'',ranges:{},head,dump,layers,start:0};
 requestBytes(0)
}
function requestBytes(start){
 showFrame.start=start;
 send('hex',{id:session.id,index:showFrame.r.idx,start})
}
function gotBytes(m){
 const f=showFrame;
 if(!f||m.id!==session.id||m.index!==f.r.idx||m.start!==f.start)return;
 if(m.start===0)f.ranges=ranges(f.r,m.data);
 f.message=m;f.dump.scrollTop=0;paintBytes()
}
function paintBytes(){
 const f=showFrame;
 if(!f?.message)return;
 const {data,start,length}=f.message,range=f.ranges[f.layer];
 for(const node of $$('.layer',f.layers))node.classList.toggle('chosen',node.dataset.key===f.layer);
 const prev=button('',()=>requestBytes(start-1024),'iconBtn','back',T('上一頁')),next=button('',()=>requestBytes(start+1024),'iconBtn','arrow',T('下一頁'));
 prev.disabled=start===0;next.disabled=start+data.length>=length;
 const rangeText=range?T('　·　選取 ')+range[0]+' – '+(range[1]-1):'';
 f.head.replaceChildren(span('', 'HEX　'+start+' – '+Math.max(start,start+data.length-1)+' / '+length+rangeText));
 if(length>1024)f.head.append(prev,next);
 const nodes=document.createDocumentFragment();
 for(let i=0;i<data.length;i+=16){
   const ln=box('hexRow',span('off',(i+start).toString(16).padStart(4,'0')));
   const section=span('digits'),ascii=span('ascii');
   for(let j=i;j<i+16;j++){
     const b=data[j],cls=range&&start+j>=range[0]&&start+j<range[1]?'lit':'';
     section.append(span(cls,b==null?'  ':b.toString(16).padStart(2,'0')));
     if(b!=null)ascii.append(span(cls,b>=32&&b<127?String.fromCharCode(b):'.'))
   }
   ln.append(section,ascii);nodes.append(ln)
 }
 f.dump.replaceChildren(nodes);
 if(range){
  const offset=(Math.floor((range[0]-start)/16)-1)*20;
  if(offset<0||offset>=f.dump.clientHeight)f.dump.scrollTop=Math.max(0,offset)
 }
}
