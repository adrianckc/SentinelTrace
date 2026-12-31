'use strict';
// The web view never performs a network request. Native code constructs all
// payloads and retains the single-use preview until it is sent or replaced.
const linkState={config:null,pack:null,tab:'mcp',format:'json',hook:{},serial:0,statusTimer:0,dirty:false,checked:0};
const hookModes={off:T('只限手動'),matches:T('有命中時通知'),always:T('完成後通知')};
function initIntegration(config){
 linkState.config=config;
 const portable=!!config.portable;
 show('storageCheck',portable);
 setText('layoutHint',portable?T('便攜模式 · 本機資料'):T('一般模式 · 本機資料'));
 setText('storageTitle',portable?T('便攜模式'):T('一般模式'));
 setText('storageMode',portable?T('Data 目錄'):T('自訂或本機目錄'));
 setText('storageIntro',portable?T('資料位置跟隨程式所在的資料夾。預設歷史庫只在你選擇儲存後建立。'):
  T('如要使用便攜模式，請解壓便攜版 ZIP，或使用 --portable 啟動桌面程式。'));
 storagePaths();
 $('hookEmpty').replaceChildren(empty(T('預覽傳送內容'),T('先核對 JSON，再決定是否傳送。'),'code'));
 selectIntegration('mcp');
 hookAction('status')
}
function storagePaths(){
 const config=linkState.config,portable=!!config.portable;
 const paths=[[T('MCP 執行檔'),config.cli],[T('目前歷史庫'),config.database]];
 if(protection.info)paths.push([T('本機偏好'),protection.info.preferences.path]);
 if(portable)paths.push([T('WebView2 資料'),config.portable+'\\WebView2']);
 $('storagePaths').replaceChildren(...paths.flatMap(([k,v])=>[el('dt','',k),el('dd','mono',v)]));
}
function selectIntegration(tab){
 linkState.tab=tab;
 for(const b of $$('[data-link-tab]'))toggle(b,b.dataset.linkTab===tab);
 show('linkMcp',tab==='mcp');show('linkHook',tab==='hook');show('linkStorage',tab==='storage');show('linkSecurity',tab==='security');
 $('integrations').scrollTop=0;
 if(tab==='hook')hookAction('status');
 integrationView()
}
function integrationView(force=false){
 if(!linkState.config)return;
 if(linkState.tab==='mcp')mcpConfig();
 if(linkState.tab==='security'||linkState.tab==='storage')securityControls();
 if(linkState.tab==='hook'){
  hookControls();if(force)hookAction('status')
 }
}
function selectMcpPack(m){
 linkState.pack=m;
 show('mcpRemove',!!m);
 setText('mcpPackName',m?.name||T('可選'));
 $('mcpPackName').title=m?.path||'';
 mcpConfig()
}
function integrationBusy(){
 return busy()||!!hist.pending||!!linkState.hook.busy||protection.working
}
function mcpConfig(){
 $('mcpPack').disabled=integrationBusy();
 const c=linkState.config,demo=$('mcpSource').value==='demo',desktop=$('mcpSource').value==='desktop',all=$('mcpAll').checked;
 const toml=linkState.format==='toml',args=['--mcp'];
 const ids=$('mcpIds').value.trim().split(',').map(s=>s.trim());
 const ok=demo||desktop||all||ids.length<=20&&new Set(ids).size===ids.length&&ids.every(s=>/^[1-9][0-9]*$/.test(s)&&Number.isSafeInteger(+s));
 show('mcpScope',!demo&&!desktop);show('mcpDesktop',desktop);if(desktop)shareControls();show('mcpDemoNote',demo);$('mcpIds').disabled=all;
 toggle($('mcpJson'),!toml);toggle($('mcpToml'),toml);
 if(demo)args.push('--demo');
 else if(desktop)args.push('--desktop');
 else{
  const alias=c.portable&&[c.portable+'\\history.sqlite3',c.portable+'\\history.secure.sqlite3'].includes(c.database);
  args.push('--db',alias?'@portable':c.database);
  if(!all)args.push('--sessions',ids.join(','));
  if($('mcpDetails').checked)args.push('--details');
  if(linkState.pack)args.push('--intel',linkState.pack.path)
 }
 const config=toml?'[mcp_servers.sentineltrace]\ncommand = '+JSON.stringify(c.cli)+'\nargs = '+JSON.stringify(args):
   JSON.stringify({mcpServers:{sentineltrace:{command:c.cli,args}}},null,2);
 setText('mcpConfig',ok?config:T('請輸入 1 至 20 個不同的正整數 ID。'));
 $('mcpConfig').classList.toggle('linkInvalid',!ok);
 $('mcpCopy').disabled=!ok||!c.cli_exists;
 setText('mcpInfo',!c.cli_exists?T('找不到同一資料夾內的 sentineltrace.exe。'):
  !ok?T('未選擇有效範圍。'):demo?T('只會讀取內置示例。請合併到客戶端現有設定。'):
  desktop?T('毋須填寫密碼。示例查詢請明確指定 source=demo。'):
  ['locked','open'].includes(protection.info?.state)||protection.info?.reserved?
  T('加密庫另需由客戶端安全提供程序環境變數 SENTINELTRACE_DB_PASSPHRASE。請勿將密碼寫入設定。'):
  T('請先確認所選記錄已儲存。移動程式後須更新設定。'));
 const labels=[T('工作階段'),T('事件搜尋'),T('告警證據'),T('程序評估'),T('偵測規則'),T('跨階段關聯')];
 if(demo||desktop||linkState.pack)labels.push(T('情報比對'));
 $('mcpTools').replaceChildren(...labels.map(t=>span('',icon('check',15),t)))
}
async function copyMcp(){
 const text=$('mcpConfig').textContent;
 try{await navigator.clipboard.writeText(text);notify(T('已複製 MCP 設定'))}
 catch{
  const range=document.createRange(),sel=window.getSelection();range.selectNodeContents($('mcpConfig'));
  sel.removeAllRanges();sel.addRange(range);
  if(document.execCommand('copy')){sel.removeAllRanges();notify(T('已複製 MCP 設定'))}
  else notify(T('已選取設定，請按 Ctrl+C 複製。'))
 }
}
function hookAction(op,extra={}){
 send('integration',{action:{op,...extra}})
}
function integrationFinished(m){
 if(linkState.checked===m.id)return;
 linkState.checked=m.id;
 if(m.live||linkState.hook.preview)hookAction('status')
}
function hookControls(){
 const m=linkState.hook,e=m.endpoint,locked=integrationBusy();
 const changed=linkState.dirty;
 const automatic=!!e&&e.mode!=='off';
 show('linkBadge',automatic);show('hookNotice',automatic);
 setText('hookNotice',automatic?T('Webhook 已啟用 · ')+hookModes[e.mode]+' · '+e.origin:'');
 $('mcpPack').disabled=locked;
 const preview=m.preview?.id===session.id&&m.preview.payload;
 const ready=finished()&&session.offset>0&&!session.meta.error;
 $('hookApply').disabled=locked||!$('hookUrl').value;
 $('hookOff').disabled=locked||(!e&&!changed);
 $('hookTest').disabled=locked||!e||changed;
 $('hookPreview').disabled=locked||!ready;
 $('hookSend').disabled=locked||!e||!preview||changed;
 for(const key of ['hookMode','hookUrl','hookSecret'])$(key).disabled=locked;
 setText('hookState',e?hookModes[e.mode]:T('未設定'));
 $('hookState').classList.toggle('linkTag',!!e);
 setText('hookOrigin',e?e.origin+' · '+(e.signed?T('已啟用簽署'):T('未簽署'))+T(' · 只限此視窗'):T('設定只在此視窗保留。關閉程式後自動清除。'));
 setText('hookPolicy',changed&&e?T('修改尚未套用，原設定仍然生效。更新時請重新輸入網址及密鑰。'):
  T('載入檔案、歷史記錄或示例均不會自動傳送。'));
 show('hookEmpty',!preview);show('hookPayload',!!preview);
 setText('hookPayload',preview?JSON.stringify(preview,null,2):'');
}
function integrationReceipt(m){
 clearTimeout(linkState.statusTimer);
 linkState.hook=m;
 const r=m.receipt,receipt=$('hookReceipt');
 if(m.busy){
  receipt.className='linkReceipt';setText('hookReceipt',T('正在處理…'));
  linkState.statusTimer=setTimeout(()=>hookAction('status'),100)
 }else if(r&&m.serial!==linkState.serial){
  linkState.serial=m.serial;
  const v=r.result;
  const msg=!r.ok?T(r.message):
   r.kind==='configure'?T('設定已套用，尚未傳送。'):
   r.kind==='disconnect'?T('已清除本視窗的接收端設定。'):
   r.kind==='preview'?T('已建立預覽，尚未傳送。'):
   v.skipped==='no_matches'?T('沒有符合條件的命中，已略過通知。'):
   v.skipped?T('監察未正常完成，已略過通知。'):
   (r.kind==='test'?T('測試'):r.kind==='auto'?T('自動通知'):T('摘要'))+T('已送達 · HTTP ')+v.status+(v.signed?T(' · 已簽署'):'');
  if(r.ok&&['configure','disconnect'].includes(r.kind)){
   linkState.dirty=false;$('hookMode').value=m.endpoint?.mode||'off'
  }
  receipt.className='linkReceipt '+(r.ok?'linkOk':'linkFail');
  receipt.replaceChildren(icon(r.ok?'check':'warning',16),span('',msg));
  if(!r.ok||['send','test','auto'].includes(r.kind))notify(msg,!r.ok)
 }
 hookControls()
}
for(const b of $$('[data-link-tab]'))b.onclick=()=>selectIntegration(b.dataset.linkTab);
$('mcpSource').onchange=$('mcpIds').oninput=$('mcpAll').onchange=$('mcpDetails').onchange=mcpConfig;
$('mcpJson').onclick=()=>{linkState.format='json';mcpConfig()};
$('mcpToml').onclick=()=>{linkState.format='toml';mcpConfig()};
$('mcpPack').onclick=()=>send('mcp_pack');
$('mcpRemove').onclick=()=>selectMcpPack(null);
$('mcpCopy').onclick=copyMcp;
$('hookUrl').oninput=$('hookSecret').oninput=$('hookMode').onchange=()=>{linkState.dirty=true;hookControls()};
$('hookApply').onclick=()=>{
 hookAction('configure',{url:$('hookUrl').value,secret:$('hookSecret').value,mode:$('hookMode').value});
 $('hookUrl').value=$('hookSecret').value='';$('hookApply').disabled=true
};
$('hookOff').onclick=()=>{$('hookUrl').value=$('hookSecret').value='';hookAction('disconnect')};
$('hookPreview').onclick=()=>hookAction('preview',{id:session.id});
$('hookSend').onclick=()=>{$('hookSend').disabled=true;hookAction('send',{id:session.id})};
$('hookTest').onclick=()=>{$('hookTest').disabled=true;hookAction('test')};
