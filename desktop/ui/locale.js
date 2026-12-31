'use strict';
// Only callers with a UI label may translate it. Never walk rendered evidence.
function systemLanguage(tag){
 return /^zh-(HK|TW|MO|Hant)(-|$)/i.test(tag)?'zh-HK':'en';
}
const locale=localStorage.getItem('ui.language')||window.appearance?.[0]||systemLanguage(navigator.language);
document.documentElement.lang=locale;
// Anchored application templates only. Captured identifiers remain unchanged.
const translatedMessages=[
 [/^程序 PID (\d+)$/,id=>'Process PID '+id],
 [/^程序樹 PID (\d+)$/,id=>'Process tree PID '+id],
 [/^網絡 ETW 未能啟動，現只顯示快照。(.*)$/,err=>'Network ETW unavailable. Showing snapshots only. '+err],
 [/^condition 找不到選擇條件 (.+)。$/,key=>'Unknown selection in condition: '+key],
 [/^condition 未使用 (.+)。$/,key=>'Selection unused in condition: '+key],
 [/^CSV 第 (\d+) 項格式錯誤。請核對欄名、數值及欄位數量。$/,n=>'Invalid CSV entry '+n+'. Check column names, values and field count.'],
 [/^情報包 JSON 第 (\d+) 行第 (\d+) 欄格式錯誤。$/,(l,c)=>'Invalid intelligence JSON at line '+l+', column '+c+'.'],
 [/^此來源 (.+) 不支援欄位 (.+)。$/,(src,key)=>src+' does not support field '+key],
 [/^不支援或重複的修飾符 (.+)。$/,k=>'Unsupported or duplicate modifier: '+k],
 [/^不支援的 Sigma 根欄位 (.+)。$/,k=>'Unsupported Sigma root field: '+k],
 [/^未支援 logsource.category (.+)。$/,k=>'Unsupported logsource.category: '+k],
 [/^無效或不支援的選擇條件 (.+)。$/,k=>'Invalid or unsupported selection: '+k],
 [/^YAML 語法錯誤，行 (\d+)，欄 (\d+)。$/,(l,c)=>'Invalid YAML at line '+l+', column '+c+'.'],
 [/^YAML 第 (\d+) 行有重複、合併或無效欄位。$/,l=>'Duplicate, merged or invalid field at YAML line '+l+'.'],
 [/^YAML 第 (\d+) 行不支援錨點、別名、標籤或此結構。$/,l=>'Unsupported anchor, alias, tag or structure at YAML line '+l+'.'],
 [/^接收端回覆 HTTP (\d+)。沒有跟隨重新導向或重試。$/,code=>'HTTP '+code+'. No redirect followed or retry attempted.']
];
function T(text){
 if(locale!=='en'||typeof text!=='string')return text;
 const key=text.trim();
 if(!Object.hasOwn(englishLabels,key)){
  for(const [pattern,format] of translatedMessages){
   const found=key.match(pattern);
   if(found)return format(...found.slice(1));
  }
 }
 return Object.hasOwn(englishLabels,key)?text.replace(key,()=>englishLabels[key]):text;
}
globalThis.translateLabel=T;
(()=>{
 const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
 while(walker.nextNode()){
  const n=walker.currentNode;
  if(!n.parentElement.closest('script,style,#language'))n.data=T(n.data);
 }
 for(const el of document.querySelectorAll('[title],[placeholder],[aria-label]')){
  for(const key of ['title','placeholder','aria-label'])if(el.hasAttribute(key))el.setAttribute(key,T(el.getAttribute(key)));
 }
 document.querySelector('.skipNav').onclick=e=>{e.preventDefault();document.getElementById('heading').focus()};
 const language=document.getElementById('language'),theme=document.getElementById('theme');
 language.value=locale;
 language.onchange=()=>{
  if(!finished()||hist.pending||protection.working||session.unsaved&&!session.saved){
   language.value=locale;
   notify(locale==='en'?'Finish the current task and save any capture before switching languages.':'切換語言前，請先完成目前工作並儲存記錄。',true);
   return;
  }
  // Restore navigation in the built-in demo only. Never store paths or event contents.
  if(isDemo())sessionStorage.setItem('demoNavigation',JSON.stringify({
   id:session.id,page,alertIndex,seq:selected?.seq,evidence:lens?.back==='alerts'
  }));
  window.ipc.postMessage('ui:'+language.value);
  localStorage.setItem('ui.language',language.value);
  location.reload();
 };
 function apply(dark){
  document.documentElement.classList.toggle('dark',dark);
  theme.setAttribute('aria-pressed',String(dark));
 }
 apply((localStorage.getItem('ui.theme')??(window.appearance?.[1]?'dark':'light'))==='dark');
 theme.onclick=()=>{
  const dark=!document.documentElement.classList.contains('dark');
  apply(dark);
  window.ipc.postMessage(dark?'ui:dark':'ui:light');
  localStorage.setItem('ui.theme',dark?'dark':'light');
 };
})();
