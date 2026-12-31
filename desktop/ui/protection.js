'use strict';
// Passwords are only sent to the native window for the requested operation.
// Never save form contents in WebView storage or include them in diagnostics.
const protection={info:null,working:false,task:'',after:'',defaults:{version:1,seconds:30,inspect:true,dns_port:null,startup:'demo',capture:'auto',mcp_format:'json'}};
const vaultLabels={empty:T('尚未建立'),plain:T('未加密'),locked:T('已上鎖'),open:T('已解鎖'),error:T('需要檢查')};
const secureOps={
 create:[T('建立加密歷史庫'),T('建立'),T('建立新的 SQLCipher 歷史庫。關閉程式後，須以密碼重新解鎖。'),true],
 recover:[T('還原加密歷史庫'),T('選擇備份檔案'),T('輸入歷史庫備份的密碼。核對所有工作階段後，會以同一密碼建立新的加密歷史庫，保留備份原檔。'),false],
 migrate:[T('將歷史庫加密'),T('建立加密副本'),T('核對所有工作階段後，使用新的加密副本。舊檔仍保留在原位。'),true],
 unlock:[T('解鎖歷史庫'),T('解鎖'),T('密碼只用於本視窗。程式會核對資料庫及封存記錄。'),false],
 backup:[T('加密設定備份'),T('選擇儲存位置'),T('設定備份使用獨立密碼。請保存於可信的位置。'),true],
 review:[T('還原設定'),T('選擇備份檔案'),T('輸入這份備份的密碼。可先核對內容，再確認是否還原。'),false]
};
function settingsForm(){
 const v=$('prefDns').value;
 return {version:1,seconds:Number($('prefSeconds').value),inspect:$('prefInspect').checked,
   dns_port:v===''?null:Number(v),startup:$('prefStartup').value,capture:$('prefCapture').value,mcp_format:$('prefFormat').value}
}
function fillPreferences(p){
 $('prefSeconds').value=p.seconds;$('prefInspect').checked=p.inspect;$('prefDns').value=p.dns_port??'';
 $('prefStartup').value=p.startup;$('prefCapture').value=p.capture;$('prefFormat').value=p.mcp_format
}
function applyPreferences(p){
 fillPreferences(p);
 $('seconds').value=p.seconds;$('inspectImage').checked=p.inspect;$('dnsPort').value=p.dns_port??'';
 linkState.format=p.mcp_format;
 mcpConfig()
}
function vaultRequired(){
 const s=protection.info;
 return s&&(s.state==='locked'||s.state==='error'||(s.state==='empty'&&s.reserved))
}
function securityStatus(s,apply=false){
 protection.info=s;
 updateSharing(s.share);
 const k=s.state, pref=s.preferences;
 const tips={
  empty:s.reserved?T('建立密碼後即可封存記錄。沒有儲存時，資料只在記憶體。'):T('已指定新的資料庫路徑。可先建立加密庫，直接存入記錄會建立未加密檔案。'),
  plain:T('目前正在使用明文 SQLite。轉換後會另存並驗證所有資料，再使用新庫。'),
  locked:T('請輸入密碼解鎖歷史庫。上鎖期間可繼續查看示例或分析檔案。'),
  open:T('SQLCipher 加密已啟用。上鎖會清除目前記錄。歷史備份沿用同一密碼。'),
  error:T('無法辨識資料庫。請保留原檔，先檢查路徑及檔案完整性。')
 };
 const op={empty:T('建立加密庫'),plain:T('轉為加密副本'),locked:T('解鎖歷史庫'),open:T('立即上鎖'),error:T('檢查資料位置')}[k];
 setText('vaultState',vaultLabels[k]);$('vaultState').classList.toggle('linkTag',k==='open'||k==='locked');
 const base=linkState.config.portable;
 setText('vaultPath',base&&s.path.startsWith(base+'\\')?'Data'+s.path.slice(base.length):s.path);
 $('vaultPath').title=s.path;setText('vaultHint',tips[k]);setText('databaseName',s.file);
 $('vaultPrimary').replaceChildren(icon('shieldCheck',16),op);show('vaultSnapshot',k==='open');show('vaultRecover',k==='empty');show('plainWarning',s.previous);
 $('securityBar').dataset.state=k;setText('securityNote',k==='open'?T('SQLCipher 已解鎖 · 本視窗可讀寫加密歷史庫。'):tips[k]);setText('securityShortcut',op);
 $('persist').disabled=!!vaultRequired();if(vaultRequired())$('persist').checked=false;
 setText('persistHint',vaultRequired()?T('請先在「整合設定 → 資料保護」建立或解鎖歷史庫，才可封存。'):
  T('本次完成後存入本機歷史庫，包括原始封包（')+(k==='open'?T('SQLCipher 加密'):T('未加密'))+'）');
 setText('prefState',pref.saved?T('已儲存在本機'):T('使用預設值'));
 show('prefWarning',!!pref.warning);setText('prefWarning',pref.warning||'');
 show('undoPreferences',pref.undo);
 linkState.config.database=s.path;
 if(apply)applyPreferences(pref.value);
 storagePaths();
 mcpConfig();
 securityControls()
}
function securityControls(){
 const disabled=integrationBusy();
 for(const b of $$('#linkSecurity button,#linkSecurity input,#linkSecurity select,#securityShortcut,#checkPortable'))b.disabled=disabled;
 $('linkSecurity').setAttribute('aria-busy',String(protection.working));
 if(protection.info?.preferences.warning)$('savePreferences').disabled=true
}
function securityMessage(text,error=false){
 const out=$('securityReceipt');
 out.className='linkReceipt '+(protection.working?'loading':error?'linkFail':'linkOk');
 out.replaceChildren(...(text&&!protection.working?[icon(error?'warning':'check',16)]:[]),span('',text))
}
function securityAction(op,extra={}){
 if(protection.working){
   if(op==='revoke'&&protection.info?.share)send('security',{action:{op}});
   return
 }
 protection.working=true;protection.task=op;
 securityControls();securityMessage(T('正在處理，請稍候…'));
 send('security',{action:{op,...extra}})
}
function securityPage(){
 go('integrations');selectIntegration('security')
}
function vaultPrompt(op,after=''){
 if(protection.working||busy()||hist.pending)return notify(T('請先等候目前工作完成。'),true);
 const [title,submit,hint,repeat]=secureOps[op];
 const form=$('secureForm');form.reset();form.dataset.op=op;protection.after=after;
 setText('secureTitle',title);setText('secureSubmit',submit);
 setText('secureIntro',hint+(op==='migrate'?T(' 新檔案為 ')+protection.info.destination:''));
 show('repeatGroup',repeat);$('vaultRepeat').required=repeat;show('secureError',false);
 $('secureDialog').showModal();$('vaultKey').focus()
}
function vaultAction(after=''){
 const k=protection.info.state;
 if(k==='error'){go('integrations');selectIntegration('storage');return}
 if(k==='open'){
  const yes=button(T('清除並上鎖'),()=>{closeModal();securityAction('lock')},'primary','shieldCheck');
  yes.id='confirmLock';
  modal(T('上鎖歷史庫'),el('p','',T('清除本視窗的記錄、標記及未儲存的輸入，停止 MCP 分享及 Webhook 通知。已封存的歷史會保留。其他視窗及已匯出的檔案不受影響。')),
    box('dialogFoot',button(T('取消'),closeModal),yes));
  return
 }
 vaultPrompt(k==='locked'?'unlock':k==='plain'?'migrate':'create',after)
}
function reviewSettings(p){
 const include=el('input');include.type='checkbox';include.id='restoreRules';
 const v=p.preferences,custom=p.exceptions||p.yara||p.intel;
 const dialog=$('modal');
 function discard(){
   protection.info.preview=null;
   if($('modalContent').contains(yes))$('modalContent').replaceChildren()
 }
 // Escape and the title-bar close button must release the same native
 // preview as Cancel. An explicit confirmation consumes it instead.
 function cancel(){discard();securityAction('cancel')}
 const yes=button(T('確認還原'),()=>{
   dialog.removeEventListener('close',cancel);
   closeModal();discard();securityAction('apply',{detection:include.checked})
 },'primary','check');yes.id='confirmRestore';
 const selectText=(id,value)=>[...$(id).options].find(o=>o.value===value)?.text||value;
 const names=[p.exceptions?T('誤報例外'):null,p.intel?T('IOC／Sigma 情報包'):null,p.yara?'YARA（'+p.yara.count+T(' 條）'):null].filter(Boolean);
 modal(T('核對設定備份'),
   pairs([[T('開啟程式時'),selectText('prefStartup',v.startup)],[T('監察模式'),selectText('prefCapture',v.capture)],
     [T('監察時間'),v.seconds+T(' 秒')],[T('額外 DNS 端口'),v.dns_port??T('不加設')],[T('程序檢查'),v.inspect?T('開啟'):T('關閉')],
     [T('MCP 設定格式'),selectText('prefFormat',v.mcp_format)],[T('偵測設定'),names.join('、')||T('沒有')]]),
   el('p','',T('只會更新本機偏好，不改動歷史庫及 Codex。還原後可在本視窗復原偏好。')),
   custom?el('label','check',include,T('同時套用上述偵測設定至本視窗。現有同類規則會被取代，請只使用可信備份。')):null,
   box('dialogFoot',button(T('取消'),closeModal),yes));
 dialog.addEventListener('close',cancel,{once:true})
}
function securityResult(m){
 if(m.kind==='revoked'&&protection.working&&protection.task!=='revoke'){
   protection.info.share=null;updateSharing(null);notify(T('已停止 MCP 分享。'));return
 }
 const op=protection.task,after=protection.after;protection.after='';protection.working=false;securityControls();
 if(op==='check_portable'){
   const d=m.data;
   const message=T(m.error)||(T('Data 讀寫正常 · 兩個程式檔案齊備 · ')+(d.enabled?T('已有便攜標記'):T('未有便攜標記，請保留 --portable'))+T(' · WebView2 運行中'));
   setText('portableReceipt',message);
   $('portableReceipt').classList.toggle('linkFail',!!m.error);
   securityMessage('');return
 }
 if(m.error){securityMessage(m.error,true);notify(m.error,true);return}
 if(m.kind==='locked'){location.reload();return}
 if(m.kind==='cancel'){if(m.state)securityStatus(m);securityMessage(T('已取消，沒有修改設定。'));return}
 securityStatus(m,['saved','undo','restored'].includes(m.kind));
 if(m.kind==='preview'){securityMessage(T('已核對備份，尚未還原。'));reviewSettings(m.preview);return}
 if(m.kind==='restored'&&m.data.detection){location.reload();return}
 const text={sharing:T('已限時分享指定工作階段。'),revoked:T('已停止 MCP 分享。'),unlocked:op==='create'?T('已建立並解鎖加密歷史庫。'):(op==='migrate'?T('已轉用加密副本'):op==='recover'?T('已還原加密歷史庫'):T('已解鎖'))+T('，已核對 ')+(m.data?.sessions_verified||0)+T(' 個工作階段。'),
  written:T('已備份並核對 ')+(m.data?.name||''),saved:T('已儲存偏好。'),undo:T('已復原之前的偏好。'),restored:T('已還原使用偏好。')}[m.kind]||'';
 securityMessage(text);if(text)notify(text);
 if(m.kind==='unlocked'){
   if(after==='archive')archiveCurrent();
   else if(page==='history')historyView(true)
 }
}
$('secureForm').onsubmit=e=>{
 e.preventDefault();
 const op=e.currentTarget.dataset.op,value=$('vaultKey').value;
 const problem=[...value.trim()].length<12||new TextEncoder().encode(value).length>1024?T('請檢查密碼長度。'):
   secureOps[op][3]&&value!==$('vaultRepeat').value?T('兩次密碼不同。'):'';
 if(problem){setText('secureError',problem);show('secureError',true);return}
 $('secureForm').reset();$('secureDialog').close();
 const extra=op==='backup'?{preferences:settingsForm(),detection:$('includeRules').checked}:{};
 securityAction(op,{password:value,...extra})
};
$('secureDialog').onclose=()=>$('secureForm').reset();
$('secureClose').onclick=$('secureCancel').onclick=()=>$('secureDialog').close();
$('checkPortable').onclick=()=>{setText('portableReceipt',T('正在檢查…'));securityAction('check_portable')};
$('vaultPrimary').onclick=$('securityShortcut').onclick=()=>vaultAction();
$('vaultRecover').onclick=()=>vaultPrompt('recover');
$('vaultSnapshot').onclick=()=>securityAction('snapshot');
$('backupSettings').onclick=()=>{if($('prefForm').reportValidity())vaultPrompt('backup')};
$('restoreSettings').onclick=()=>vaultPrompt('review');
$('prefForm').onsubmit=e=>{e.preventDefault();securityAction('save',{preferences:settingsForm()})};
$('prefForm').oninput=()=>setText('prefState',T('尚未儲存'));
$('resetPreferences').onclick=()=>{fillPreferences(protection.defaults);setText('prefState',T('尚未儲存'))};
$('undoPreferences').onclick=()=>securityAction('undo');

let shareTimer,shareUntil=0;
function updateSharing(share){
 clearInterval(shareTimer);
 shareUntil=share?Date.now()+share.seconds*1000:0;
 if(share){
   $('mcpSource').value='desktop';
   $('shareIds').value=share.sessions.join(',');
   shareTimer=setInterval(()=>{
     if(Date.now()>=shareUntil){
       clearInterval(shareTimer);
       securityAction('revoke');
     }
     shareControls()
   },1000)
 }
 shareControls()
}
function sharedIds(){
 const ids=$('shareIds').value.trim().split(',').map(id=>id.trim());
 return ids.length<=20&&new Set(ids).size===ids.length&&ids.every(id=>/^[1-9][0-9]*$/.test(id)&&Number.isSafeInteger(+id))?ids.join(','):''
}
function shareControls(){
 const ready=protection.info?.state==='open',s=Math.max(0,Math.ceil((shareUntil-Date.now())/1000)),active=!!s;
 show('shareSetup',!ready);show('shareFields',ready);
 const left=Math.floor(s/60)+T(' 分 ')+(s%60)+T(' 秒');
 setText('shareHint',active?T('分享中 · ')+left+T(' 後停止。上鎖或關閉程式亦會停止分享。'):
   ready?T('尚未分享。指定 1 至 20 個已封存的工作階段。'):T('請先建立或解鎖加密庫。未分享期間，Codex 只能查閱內置規則及明確指定的示例。'));
 $('shareStart').disabled=!ready||!sharedIds()||integrationBusy();
 $('shareIds').disabled=active;$('shareSelection').disabled=active||!hist.chosen.size;$('shareIntel').disabled=active;
 show('shareStart',!active);show('shareStop',active);show('shareQuickStop',active);
 setText('shareQuickStop',T('停止 MCP 分享 · ')+left)
}
$('shareSetup').onclick=securityPage;
$('shareIds').oninput=shareControls;
$('shareSelection').onclick=()=>{$('shareIds').value=[...hist.chosen].join(',');shareControls()};
$('shareStop').onclick=$('shareQuickStop').onclick=()=>securityAction('revoke');
$('shareStart').onclick=()=>{
 const sessions=sharedIds(),intelligence=$('shareIntel').checked;if(!sessions)return;
 const allow=button(T('確認分享'),()=>{closeModal();securityAction('share',{sessions,intelligence})},'primary');allow.id='confirmShare';
 modal(T('限時分享工作階段'),pairs([[T('工作階段 ID'),sessions],[T('有效時間'),T('15 分鐘')],[T('情報比對'),intelligence?T('已允許'):T('不允許')]]),
   el('p','',T('同一 Windows 帳戶使用此 CLI 的 MCP 客戶端可以查閱時間、PID、事件類別、分數及證據序號。查詢結果可能被保留或送往模型供應商。')),
   box('dialogFoot',button(T('取消'),closeModal),allow))
};
