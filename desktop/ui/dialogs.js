'use strict';
let mode='basic',sources=[],chosen=null;
const descriptions={
 basic:T('每 400 ms 比較程序及 TCP／UDP 端點，另用網絡 ETW 捕捉短暫活動。只監察指定 PID，預設不包括子程序。'),
 timeline:T('收集指定程序樹的程序、檔案、登錄檔、網絡及 DNS 事件，並即時套用關聯規則。收集器需要 Windows UAC 確認。'),
 packet:T('在一個本機 IPv4 介面擷取原始封包，可能包含敏感內容。請只選用獲授權的流量。Windows 未必會提供環回封包。')
};
function setMode(next){
 mode=next;for(const b of $$('#modes button'))toggle(b,b.dataset.mode===mode);
 const packet=mode==='packet',basic=mode==='basic';
 const pair=packet&&$('pairProcess').checked;
 show('processConfig',!packet||pair);show('packetConfig',packet);show('allLabel',basic);
 show('pairTip',pair);$('capture').classList.toggle('paired',pair);
 if(!basic)$('all').checked=false;
 show('inspectLabel',!packet&&!$('all').checked);
 for(const field of $$('#packetConfig input,#packetConfig select'))field.disabled=!packet;
 $('target').disabled=packet&&!pair||$('all').checked;
 setText('modeInfo',descriptions[mode]);setText('privilege',basic?T('一般權限'):T('需要 UAC 確認'));
 show('captureMsg',false);candidates()
}
function candidates(){
 const host=$('candidates'),q=$('target').value.trim().toLowerCase();host.replaceChildren();
 if($('all').checked){host.append(span('caption',T('已選擇全部程序。')));return}
 const found=sources.filter(a=>String(a.pid).includes(q)||a.name.toLowerCase().includes(q));
 if(/^\d+$/.test(q))found.sort((a,b)=>(b.pid===+q)-(a.pid===+q));
 for(const a of found.slice(0,90)){
   const b=button('',()=>{chosen=a;$('target').value=String(a.pid);candidates();host.scrollTop=0},'candidate');
   b.append(icon('process',15),span('ellip',a.name),span('caption','PID '+a.pid));
   toggle(b,a.pid===chosen?.pid||String(a.pid)===q);host.append(b)
 }
 if(!found.length)host.append(span('caption',sources.length?T('找不到程序。請核對 PID 或重新整理。'):T('正在讀取程序…')))
}
function gotSources(m){
 sources=m.processes;
 const iface=$('iface'),last=iface.value;iface.replaceChildren();
 iface.add(new Option(m.addresses.length?T('選擇一個介面'):T('找不到本機介面'),''));
 for(const ip of m.addresses)iface.add(new Option(ip,ip));
 if(m.addresses.includes(last))iface.value=last;
 candidates()
}
function capture(next){
 confirmReplace(()=>{
  chosen=null;sources=[];$('target').value='';$('all').checked=false;$('pairProcess').checked=false;$('persist').checked=false;
  setMode(next);send('sources');$('capture').showModal();
  $(mode==='packet'?'iface':'target').focus()
 })
}
function captureError(msg){setText('captureMsg',msg);show('captureMsg',true)}
$('captureForm').onsubmit=e=>{
 e.preventDefault();
 const config={mode,seconds:Number($('seconds').value)};
 if(mode==='packet'){
   config.ip=$('iface').value;
   if(!config.ip)return captureError(T('請選擇本機 IPv4 介面。'));
   config.port=Number($('port').value)||null;config.peer=$('peer').value.trim()||null;
   if(config.peer&&(!/^\d{1,3}(\.\d{1,3}){3}$/.test(config.peer)||config.peer.split('.').some(o=>Number(o)>255||String(+o)!==o)))
     return captureError(T('請輸入有效對端 IPv4。'));
   config.dns_port=Number($('dnsPort').value)||null
 }else if(mode==='basic'&&$('all').checked)config.all=true;
 else{
   const q=$('target').value.trim();
   if(!/^\d+$/.test(q)||Number(q)<1||Number(q)>4294967295)return captureError(T('請從清單選擇程序或輸入有效的 PID。'));
   config.pid=Number(q);
   config.birth=(chosen?.pid===config.pid?chosen:sources.find(a=>a.pid===config.pid))?.birth||null
 }
 let pair=null;
 if(mode==='packet'&&$('pairProcess').checked){
   const pid=Number($('target').value),candidate=chosen?.pid===pid?chosen:sources.find(s=>s.pid===pid);
   if(!candidate?.birth)return captureError(T('請選擇有效的配對程序。'));
   pair={pid,birth:candidate.birth}
 }
 $('capture').close();send('start',{config,pair,persist:$('persist').checked,inspect:!!config.pid&&$('inspectImage').checked})
};
$('capture').onclose=()=>{sources=[];chosen=null;$('candidates').replaceChildren()};
for(const b of $$('#modes button'))b.onclick=()=>setMode(b.dataset.mode);
$('target').oninput=()=>{chosen=null;candidates();$('candidates').scrollTop=0};
$('all').onchange=()=>setMode(mode);
$('pairProcess').onchange=()=>{setMode(mode);if($('pairProcess').checked)$('target').focus()};
$('refresh').onclick=()=>{chosen=null;send('sources')};
for(const b of $$('[data-close]'))b.onclick=()=>b.closest('dialog').close();
function confirmReplace(next){
 if(busy())return notify(T('請先停止目前的收集。'),true);
 if((session.unsaved&&!session.saved&&session.offset)||session.marked){
   modal(T('更換目前記錄'),el('p','',T('新的工作階段會取代記憶體內的記錄及標記。需要保留原始資料的話，請先匯出。')),
     box('dialogFoot',button(T('取消'),closeModal),button(T('先匯出'),()=>{closeModal();saveSession()},'','export'),
       button(T('繼續更換'),()=>{closeModal();next()},'primary')));return
 }
 next()
}
function openFile(withPort=false){
 confirmReplace(()=>{
   if(!withPort)return send('open',{dns_port:null});
   const input=el('input');input.id='openPort';input.type='number';input.min='1';input.max='65535';input.placeholder=T('預設 53 及 5353');
   modal(T('開啟封包記錄'),el('label','',T('額外 DNS 端口'),input),
     el('p','caption',T('指定實驗用端口，會一併嘗試解碼該端口的 DNS。')),
     box('dialogFoot',button(T('取消'),closeModal),button(T('選擇檔案'),()=>{if(!input.reportValidity())return;closeModal();send('open',{dns_port:Number(input.value)||null})},'primary','folder')))
 })
}
function saveSession(){
 if(!finished()||!session.offset)return;
 const save=()=>send('save',{id:session.id,selection:null});
 if(!session.meta.error)return save();
 modal(T('匯出部分記錄'),el('p','',T('收集或讀取未完成。匯出的資料可能缺少結束統計或證據，未必能重新載入。')),
  box('dialogFoot',button(T('取消'),closeModal),button(T('匯出部分記錄'),()=>{closeModal();save()},'primary')))
}
function conditions(){
 const field=el('select'),op=el('select'),value=el('input');
 field.id='field';op.id='op';value.id='value';value.placeholder=T('輸入數值或文字');
 for(const k of TraceQuery.fields)field.add(new Option(k,k));
 field.value=packetMode()?'ip.addr':'pid';
 function operators(){
  const isNumber=['pid','ppid','seq','bytes','score','port','src.port','dst.port','tcp.port','udp.port','dns.type'].includes(field.value);
  op.replaceChildren();
  for(const k of (isNumber?['==','!=','>','>=','<','<=']:['==','!=','contains','starts_with','ends_with']))op.add(new Option(k,k))
 }
 field.onchange=operators;operators();
 const apply=()=>{
   if(!value.value.trim()){value.focus();return}
   const expr=field.value+' '+op.value+' '+TraceQuery.quote(value.value.trim());
   try{TraceQuery.compile(expr)}catch(e){value.setCustomValidity(e.message);value.reportValidity();return}
   closeModal();addQuery(expr)
 };
 value.oninput=()=>value.setCustomValidity('');value.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();apply()}};
 modal(T('加入篩選條件'),box('pair',el('label','',T('欄位'),field),el('label','',T('比較方式'),op)),el('label','',T('值'),value),
   box('dialogFoot',button(T('取消'),closeModal),button(T('加入條件'),apply,'primary','filter')))
}
function filterHelp(){
 const list=box('exprList');
 for(const expr of ['pid == 1001 && (dns || tcp)','file && path ends_with ".txt"','registry && key contains "Software"',
     'ip.addr == 127.0.0.1','udp.port == 53 || dns','score >= 70 && rule == ST-003','marked || failed']){
   list.append(button(expr,()=>{closeModal();changeQuery(expr)},'mono'))
 }
 modal(T('顯示篩選器'),el('p','',T('輸入關鍵字或條件式。點選例子套用，右鍵記錄可按欄位加入條件。')),
   list,el('p','',T('支援 ==、!=、>、>=、<、<=、contains、starts_with、ends_with、&&、||、! 及括號。文字忽略大小寫。')),
   el('p','caption',T('分數為事件參與的最高告警分數，包括已抑制告警。缺少欄位時比較不成立。此為 SentinelTrace 語法。')),
   el('p','mono caption',TraceQuery.fields.join('  ·  ')))
}
function health(){
 const s=session,m=s.meta;
 const host=box('guidance',pairs([[T('來源'),m.label],[T('模式'),modeNames[m.kind]],[T('已接收記錄'),num(s.offset)],
   [T('資料大小'),bytes(m.bytes||0)],[T('原始事件或封包'),num(s.rows.length)],[T('未核實身份'),packetMode()?null:num(s.unknown)],
   [T('已解碼封包'),packetMode()?num(s.decoded):null],[T('備註'),m.note],[T('收集錯誤'),m.error]]));
 for(const [name,data] of [[T('收集統計'),s.stats],[T('偵測統計'),s.detect],[T('工作階段'),s.header]])
   if(Object.keys(data).length)host.append(el('h3','',name),pretty(data));
 if(packetMode())host.append(el('p','caption',T('原生 IPv4 擷取不提供丟包統計。未解碼封包仍可查看原始位元組。')));
 const clear=button(T('清除記憶體內的記錄'),()=>{closeModal();confirmReplace(()=>send('clear'))},'','trash');
 clear.disabled=busy();host.append(box('dialogFoot',clear));
 modal(T('收集及偵測統計'),host)
}
function policies(){
 const choose=remove=>{closeModal();send('policy',{remove})};
 const clear=button(T('移除例外'),()=>choose(true)),load=button(T('載入例外檔案'),()=>choose(false),'primary','folder');
 clear.disabled=!policy||busy();load.disabled=busy();
 modal(T('誤報例外'),pairs([[T('目前檔案'),policy||T('未載入')],[T('已抑制'),session.alerts.length-session.alertTotal+T(' 項')]]),
   el('p','',T('從告警詳情建立有期限的例外。只會套用規則、程序名稱、目標及分數上限均符合的項目。')),
   el('p','caption',T('更換例外會對已完成的時間線重新分析，重設篩選及標記。例外只在目前視窗生效。')),
   box('dialogFoot',clear,load))
}
function help(){
 modal(T('使用 SentinelTrace'),el('h3','',T('開始監察')),el('p','',T('先選擇程序及網絡、完整時間線或封包擷取。七條內置關聯規則只套用於完整時間線。載入本機情報包後，亦可比對程序、網絡及封包。監察期間可暫停畫面，收集會繼續。')),
   el('h3','',T('分析記錄')),el('p','',T('可開啟 JSONL、NDJSON、PCAPNG 及支援的 PCAP。封包按雙向端點分組，不會重組 TCP。擷取時可選擇指定 PID 同步配對，有歧義時不會指定程序。')),
   el('h3','',T('歷史調查')),el('p','',T('在歷史調查頁存入目前記錄，或在開始監察時勾選本次儲存。可跨階段搜尋、查看相同指標及匯出 HTML 或 JSON。資料庫保留原始記錄及封包。可在「整合設定 → 資料保護」加密或解鎖。')),
   el('h3','',T('整合設定')),el('p','',T('MCP 預設使用內置示例。選用歷史庫時，請限制可讀的工作階段。Webhook 預設關閉，可先預覽統計摘要。資料位置分頁會列出目前的歷史庫及便攜模式。')),
   pairs([['Ctrl + O',T('開啟記錄')],['Ctrl + S',T('匯出完整記錄')],['Ctrl + F',T('搜尋目前清單')],['↑ ／ ↓',T('移動所選記錄')],[T('空白鍵'),T('標記所選記錄')]]),
   el('p','caption',T('每次最多 300 秒，記憶體記錄上限為 50,000 筆或 64 MiB。關窗會停止收集，未儲存的資料會捨棄。已存入歷史庫的記錄會保留。時間以香港時間顯示。')),
   box('actionRow',button(T('指定 DNS 端口開啟封包'),()=>{closeModal();openFile(true)},'','folder'),
     button(T('查閱篩選語法'),()=>{closeModal();if(!isExplorer())go('events');filterHelp()},'','filter')))
}
