/* A bounded display-filter grammar. No eval, regex input or executable content. */
'use strict';
const TraceQuery=(()=>{
 const T=globalThis.translateLabel || (text=>text);
 const fields={
   pid:r=>r.pid,ppid:r=>r.actor?.parent_pid,process:r=>r.name,birth:r=>r.actor?.birth??r.link?.birth,pairing:r=>r.link?.state,
   category:r=>r.category,event:r=>r.event,seq:r=>r.seq,protocol:r=>r.protocol,
   status:r=>r.raw.status??r.raw.state,result:r=>r.result,path:r=>r.raw.path,key:r=>r.raw.key,
   value:r=>r.raw.value_name,target:r=>r.target,bytes:r=>r.length,
   'ip.addr':r=>[r.src.ip,r.dst.ip],'ip.src':r=>r.src.ip,'ip.dst':r=>r.dst.ip,
   port:r=>[r.src.port,r.dst.port],'src.port':r=>r.src.port,'dst.port':r=>r.dst.port,
   'tcp.port':r=>r.protocol==='TCP'?[r.src.port,r.dst.port]:[],
   'udp.port':r=>r.protocol==='UDP'?[r.src.port,r.dst.port]:[],
   'dns.name':r=>r.query,'dns.type':r=>r.raw.qtype??r.raw.decoded?.dns?.qtype,
   score:r=>r.score||undefined,rule:r=>r.rules,technique:r=>r.techniques,
   severity:r=>r.score?risk(r.score):undefined,disposition:r=>r.dispositions,
   text:r=>r.search
 };
 const aliases={'process.name':'process','process.pid':'pid','operation':'event','file.path':'path',
   'registry.key':'key','dns.qry.name':'dns.name','frame.len':'bytes','frame.number':'seq',
   ip:'ip.addr',name:'process','rule.id':'rule','tcp.srcport':'src.port','tcp.dstport':'dst.port',
   'udp.srcport':'src.port','udp.dstport':'dst.port','dns.qry.type':'dns.type'};
 const numeric=new Set(['pid','ppid','seq','bytes','score','port','src.port','dst.port','tcp.port','udp.port','dns.type']);
 const flags={
   tcp:r=>r.protocol==='TCP',udp:r=>r.protocol==='UDP',dns:r=>!!r.query||r.category==='dns',
   file:r=>r.category==='file',network:r=>r.category==='network',registry:r=>r.category==='registry',
   process:r=>r.category==='process',packet:r=>r.category==='packet',
   alert:r=>r.score>0,marked:r=>r.marked,late:r=>r.raw.late===true,failed:r=>r.failed,
 };
 const ops=['==','!=','>=','<=','>','<','contains','starts_with','ends_with'];
 const risk=n=>n>=90?'critical':n>=70?'high':n>=40?'medium':'low';
 const lower=x=>String(x).toLowerCase();
 function endpoint(value){
   if(typeof value!=='string')return {};
   const m=value.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})$/);
   return m?{ip:m[1]||m[2],port:Number(m[3])}:{ip:value}
 }
 const quote=s=>'"'+String(s).replaceAll('\\','\\\\').replaceAll('"','\\"')+'"';
 function lex(s){
   const tokens=[];
   let i=0;
   while(i<s.length){
     if(tokens.length>=150)throw Error(T('條件過多，請縮短篩選式。'));
     const c=s[i];
     if(/\s/.test(c)){i++;continue}
     if(c==='"'||c==="'"){
       i++;
       let value='';
       while(i<s.length&&s[i]!==c){
         if(s[i]==='\\'&&[c,'\\'].includes(s[i+1]))i++;
         value+=s[i++]
       }
       if(i===s.length)throw Error(T('請補上結尾引號。'));
       i++;tokens.push({value,kind:'string'});continue
     }
     const m=s.slice(i).match(/^(?:==|!=|>=|<=|&&|\|\||[()!<>]|[^\s()!<>=&|"']+)/);
     if(!m)throw Error(T('請使用 ==、!=、&& 或 ||。'));
     const word=m[0];tokens.push({kind:'word',value:word});i+=word.length
   }
   return tokens
 }
 function compile(input){
   const s=input.trim();
   if(!s)return ()=>true;
   if(s.length>1200)throw Error(T('篩選式太長。'));
   if(!/[=<>!&|]/.test(s)&&!s.startsWith('(')&&!/(?:^|\s)(?:contains|starts_with|ends_with|and|or|not)(?:\s|$)/i.test(s)&&!Object.hasOwn(flags,lower(s))){
     const q=lower(s.startsWith('"')&&s.endsWith('"')?s.slice(1,-1):s);
     return r=>r.search.includes(q)
   }
   const tokens=lex(s);let i=0;
   const word=()=>tokens[i]?.kind==='word'?lower(tokens[i].value):'';
   function consume(...a){if(a.includes(word())){i++;return true}return false}
   function atom(depth){
     if(depth>14)throw Error(T('括號或否定條件層數過多。'));
     if(consume('!','not')){const f=atom(depth+1);return r=>!f(r)}
     if(consume('(')){
       const f=or(depth+1);if(!consume(')'))throw Error(T('請補上右括號。'));return f
     }
     const first=word();
     if(!first)throw Error(T('請輸入欄位或協定名稱。'));
     i++;
     if(Object.hasOwn(flags,first)&&!ops.includes(word()))return flags[first];
     const field=Object.hasOwn(aliases,first)?aliases[first]:first;
     if(!Object.hasOwn(fields,field))throw Error(T('未知欄位「')+first+'」。');
     const op=word();if(!consume(...ops))throw Error(T('請在 ')+first+T(' 後加入比較運算符。'));
     if(!tokens[i]||['(',')','and','or','&&','||','!'].includes(word())||ops.includes(word()))throw Error(T('請輸入比較值。'));
     let value=tokens[i++].value;
     if(field==='dns.type'){
       const dns={a:1,ns:2,cname:5,soa:6,ptr:12,mx:15,txt:16,aaaa:28,srv:33,https:65};
       if(Object.hasOwn(dns,lower(value)))value=String(dns[lower(value)])
     }
     if(value==='')throw Error(T('比較值不可留空。'));
     const num=numeric.has(field);
     if(num&&(!/^\d+$/.test(value)||!Number.isSafeInteger(+value)||!['==','!=','>=','<=','>','<'].includes(op)))throw Error(field+T(' 需要整數比較。'));
     if(!num&&['<','<=','>','>='].includes(op)&&field!=='status')throw Error(T('此欄位只支援文字比較。'));
     const numericStatus=field==='status'&&['<','<=','>','>='].includes(op);
     if(numericStatus&&!/^\d+$/.test(value))throw Error(T('請提供數字狀態碼。'));
     const val=num||numericStatus?Number(value):lower(value);
     const test=x=>{
       x=num||numericStatus?Number(x):lower(x);
       switch(op){
         case '==':case '!=':return x===val;
         case '>':return x>val; case '<':return x<val;
         case '>=':return x>=val; case '<=':return x<=val;
         case 'contains':return x.includes(val);
         case 'starts_with':return x.startsWith(val);
         case 'ends_with':return x.endsWith(val)
       }
     };
     return r=>{
       if(first.startsWith('tcp.')&&r.protocol!=='TCP')return false;
       if(first.startsWith('udp.')&&r.protocol!=='UDP')return false;
       const v=fields[field](r);
       const arr=(Array.isArray(v)?v:[v]).filter(n=>n!=null&&n!=='');
       return arr.length>0&&(op==='!='?!arr.some(test):arr.some(test))
     }
   }
   function and(depth){
     const terms=[atom(depth)];while(consume('&&','and'))terms.push(atom(depth));
     return terms.length===1?terms[0]:r=>terms.every(f=>f(r))
   }
   function or(depth){
     const terms=[and(depth)];while(consume('||','or'))terms.push(and(depth));
     return terms.length===1?terms[0]:r=>terms.some(f=>f(r))
   }
   const result=or(0);
   if(i!==tokens.length)throw Error(T('條件之間需要 && 或 ||。路徑包含空格時請加引號。'));
   return result
 }
 return {compile,quote,risk,endpoint,fields:Object.keys(fields)}
})();
if(typeof module!=='undefined')module.exports=TraceQuery;
