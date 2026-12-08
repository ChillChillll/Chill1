'use strict';
const $=id=>document.getElementById(id), STORE='iphone20promax.v4.vaults', ITER=600000;
let records=[],active=null,dek=null,dekRaw=null,entries=[],toastTimer=null,pendingRecovery=null,deleteTargetId=null,clipboardTimer=null,storageHealthy=true,storageError='',activeBaseline=null,tabChannel=null;
const enc=new TextEncoder(),dec=new TextDecoder();
const IDLE_LIMIT=5*60*1000;let idleTimer=null;
function toast(s){$('toast').textContent=s;$('toast').classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').classList.remove('show'),2800)}
function status(s){$('syncStatus').textContent=s}
function rand(n){return crypto.getRandomValues(new Uint8Array(n))}function b64(a){let x='';a.forEach(v=>x+=String.fromCharCode(v));return btoa(x)}function un64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}
function hex(a){return [...a].map(x=>x.toString(16).padStart(2,'0')).join('').toUpperCase()}
function validCredential(s){return s.length>=12&&/\p{Lu}/u.test(s)&&/[^\p{L}\p{N}\s]/u.test(s)}
function credentialHint(label){return label+' cần ít nhất 12 ký tự, có ít nhất 1 chữ viết hoa và 1 ký tự đặc biệt.'}
async function derive(pass,salt){const m=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(data,key){const iv=rand(12),ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(data)));return {iv:b64(iv),ct:b64(new Uint8Array(ct))}}
async function openSeal(box,key){const p=await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(box.iv)},key,un64(box.ct));return JSON.parse(dec.decode(p))}
async function wrap(raw,key){const iv=rand(12),ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,raw);return {iv:b64(iv),ct:b64(new Uint8Array(ct))}}
async function unwrap(box,key){return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(box.iv)},key,un64(box.ct)))}
function load(){
  try{
    const raw=localStorage.getItem(STORE);
    if(raw!==null&&raw.length>4_500_000)throw new Error('Dữ liệu kho vượt giới hạn an toàn của bộ nhớ ứng dụng.');
    if(raw===null){records=[];storageHealthy=true;storageError='';return true;}
    const x=JSON.parse(raw);
    if(!Array.isArray(x)||x.length>100||!x.every(validRecord))throw new Error('Dữ liệu kho không hợp lệ hoặc bị hỏng.');
    const ids=new Set(),labels=new Set();
    for(const r of x){
      if(ids.has(r.id)||labels.has(r.label.toLocaleLowerCase()))throw new Error('Dữ liệu có kho trùng định danh hoặc tên.');
      ids.add(r.id);labels.add(r.label.toLocaleLowerCase());
    }
    records=x;storageHealthy=true;storageError='';return true;
  }catch(err){
    records=[];storageHealthy=false;storageError=err?.message||'Không đọc được dữ liệu lưu trữ.';
    return false;
  }
}
function validBox(b){try{return !!b&&typeof b.iv==='string'&&un64(b.iv).length===12&&typeof b.ct==='string'&&un64(b.ct).length>=16}catch{return false}}
function validRecord(r){try{return !!r&&r.version===4&&typeof r.id==='string'&&r.id.length<=100&&typeof r.label==='string'&&r.label.trim().length>0&&r.label.length<=40&&typeof r.masterSalt==='string'&&un64(r.masterSalt).length===16&&validBox(r.masterWrap)&&typeof r.recoverySalt==='string'&&un64(r.recoverySalt).length===16&&validBox(r.recoveryWrap)&&validBox(r.dataBox)}catch{return false}}
function persist(){
  if(!storageHealthy)throw new Error('Bộ nhớ đang ở trạng thái lỗi. Ứng dụng đã chặn ghi đè để bảo vệ dữ liệu cũ.');
  if(!Array.isArray(records)||records.length>100||!records.every(validRecord))throw new Error('Dữ liệu kho không hợp lệ; đã chặn thao tác lưu.');
  const serialized=JSON.stringify(records);
  if(serialized.length>4_500_000)throw new Error('Dung lượng kho vượt giới hạn an toàn của bộ nhớ trình duyệt.');
  localStorage.setItem(STORE,serialized);
  if(active)activeBaseline=JSON.stringify(active);
}
function show(id){
  if(!storageHealthy){$('managerMessage').textContent='Không thể mở kho vì dữ liệu lưu trữ có lỗi. Không tạo kho mới hoặc ghi đè. Hãy giữ nguyên dữ liệu trình duyệt và phục hồi từ bản sao lưu nếu có.';return;}
  active=records.find(r=>r.id===id);if(!active)return;
  activeBaseline=JSON.stringify(active);
  $('managerScreen').hidden=true;$('unlockScreen').hidden=false;$('vaultScreen').hidden=true;
  $('unlockTitle').textContent=active.label;$('unlockHint').textContent='Nhập mật khẩu chính của kho để giải mã dữ liệu.';
  $('masterPassword').value='';$('unlockMessage').textContent='';status('Đang chờ mở khóa');
}
function installPasswordVisibilityToggles(){
  document.querySelectorAll('input[type="password"]').forEach(input=>{
    if(input.id==='entryPassword'||input.dataset.visibilityToggle==='ready')return;
    const parent=input.parentElement;
    const wrap=document.createElement('div');
    wrap.className='password-field';
    parent.insertBefore(wrap,input);
    wrap.appendChild(input);
    const btn=document.createElement('button');
    btn.type='button';btn.className='secondary small password-toggle';
    btn.textContent='Hiện';btn.setAttribute('aria-label','Hiện mật khẩu');
    btn.addEventListener('click',()=>{
      const showing=input.type==='password';
      input.type=showing?'text':'password';
      btn.textContent=showing?'Ẩn':'Hiện';
      btn.setAttribute('aria-label',showing?'Ẩn mật khẩu':'Hiện mật khẩu');
    });
    wrap.appendChild(btn);
    input.dataset.visibilityToggle='ready';
  });
}
function clearSensitiveInputs(){
  ['masterPassword','entryPassword','entryId','newMaster','newMaster2','newRecoverySecret','confirmRecoverySecret','recoveryCodeInput','recoverySecretInput','resetMaster1','resetMaster2','changeCurrentMaster','changeNewMaster','changeNewMaster2','username','notes','service','website'].forEach(id=>{const el=$(id);if(el)el.value=''});
  document.querySelectorAll('input[type="text"][data-visibility-toggle="ready"]').forEach(el=>{el.type='password';const btn=el.parentElement.querySelector('.password-toggle');if(btn){btn.textContent='Hiện';btn.setAttribute('aria-label','Hiện mật khẩu')}});
  document.querySelectorAll('input[data-visibility-toggle="ready"]').forEach(el=>{if(el.type!=='password')el.type='password'});
  if($('entryPassword'))$('entryPassword').type='password';
  if($('recoveryCodeDisplay'))$('recoveryCodeDisplay').textContent='';
  if($('confirmRecoverySecret'))$('confirmRecoverySecret').value='';
  if($('togglePassword'))$('togglePassword').textContent='Hiện';
}
function stopIdleTimer(){if(idleTimer!==null){clearTimeout(idleTimer);idleTimer=null}}
function resetIdleTimer(){stopIdleTimer();if(!dek||!active)return;idleTimer=setTimeout(()=>lock('Đã tự động khóa sau 5 phút không hoạt động.'),IDLE_LIMIT)}
function installActivityWatchers(){const activity=()=>resetIdleTimer();['pointerdown','keydown','touchstart','scroll'].forEach(name=>document.addEventListener(name,activity,{passive:true}));document.addEventListener('visibilitychange',()=>{if(document.hidden&&dek)lock('Kho đã khóa khi bạn rời ứng dụng.')});window.addEventListener('pagehide',()=>{if(dek)lock('Kho đã khóa.')})}
function manager(){
  stopIdleTimer();clearSensitiveInputs();clearEntryDOM();
  if($('entryDialog').open)$('entryDialog').close();
  if($('deleteEntryDialog').open)$('deleteEntryDialog').close();
  deleteEntryTargetId=null;
  active=null;activeBaseline=null;dek=null;dekRaw=null;entries=[];
  $('managerScreen').hidden=false;$('unlockScreen').hidden=true;$('vaultScreen').hidden=true;$('lockBtn').hidden=true;
  renderList();status(storageHealthy?'Lưu trên thiết bị':'Lỗi dữ liệu – chỉ đọc');
}
function clearEntryDOM(){
  const w=$('entries');if(w)w.replaceChildren();
  if($('search'))$('search').value='';
  if($('countAll'))$('countAll').textContent='0';
  if($('countGroups'))$('countGroups').textContent='0';
}
function renderList(){const w=$('vaultList');w.replaceChildren();if(!storageHealthy){const p=document.createElement('p');p.className='message';p.textContent='CẢNH BÁO: '+storageError+' Ứng dụng đã chặn tạo, nhập và ghi dữ liệu để tránh ghi đè kho cũ. Không xóa dữ liệu trình duyệt.';w.append(p);$('createVaultBtn').disabled=true;$('importBtn').disabled=true;$('exportAllBtn').disabled=true;return;}$('createVaultBtn').disabled=false;$('importBtn').disabled=false;$('exportAllBtn').disabled=false;if(!records.length){const p=document.createElement('p');p.className='empty';p.textContent='Chưa có kho nào. Hãy tạo kho đầu tiên.';w.append(p);return}records.forEach(r=>{const card=document.createElement('div');card.className='vault-card';const left=document.createElement('div');const b=document.createElement('b');b.textContent=r.label;const sm=document.createElement('small');sm.textContent='Kho mã hóa độc lập';left.append(b,sm);const actions=document.createElement('div');actions.className='entry-actions';const btn=document.createElement('button');btn.className='secondary';btn.textContent='Mở kho';btn.onclick=()=>show(r.id);const del=document.createElement('button');del.className='danger';del.textContent='Xóa';del.setAttribute('aria-label','Xóa kho '+r.label);del.onclick=()=>openDeleteVault(r.id);actions.append(btn,del);card.append(left,actions);w.append(card)})}
function randomFromAlphabet(length,alphabet){const out=[];const limit=Math.floor(256/alphabet.length)*alphabet.length;while(out.length<length){for(const b of rand(Math.max(16,length-out.length))){if(b<limit){out.push(alphabet[b%alphabet.length]);if(out.length===length)break;}}}return out.join('')}
function makeCode(){const raw=randomFromAlphabet(15,'ABCDEFGHJKLMNPQRSTUVWXYZ23456789');return raw.match(/.{1,5}/g).join('-')}
async function createVault(e){e.preventDefault();if(!storageHealthy){$('createMessage').textContent='Bộ nhớ đang lỗi. Đã chặn tạo kho để bảo vệ dữ liệu hiện có.';return;}const label=$('newVaultName').value.trim(),p=$('newMaster').value,p2=$('newMaster2').value,secret=$('newRecoverySecret').value;if(!validCredential(p)){$('createMessage').textContent=credentialHint('Mật khẩu chính');return}if(p!==p2){$('createMessage').textContent='Hai ô mật khẩu chính không khớp.';return}if(!validCredential(secret)){$('createMessage').textContent=credentialHint('Bí mật khôi phục');return}if(!label){$('createMessage').textContent='Hãy đặt tên cho kho.';return}if(records.some(r=>r.label.toLowerCase()===label.toLowerCase())){$('createMessage').textContent='Tên kho này đã tồn tại. Hãy chọn tên khác.';return}
try{const raw=rand(32),code=makeCode(),ms=rand(16),rs=rand(16),masterKey=await derive(p,ms),recoveryKey=await derive(code.replace(/-/g,'')+'|'+secret,rs),data={entries:[]},dataBox=await seal(data,await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']));const rec={app:'Bắp Thối',version:4,id:crypto.randomUUID(),label,createdAt:new Date().toISOString(),masterSalt:b64(ms),masterWrap:await wrap(raw,masterKey),recoverySalt:b64(rs),recoveryWrap:await wrap(raw,recoveryKey),dataBox};pendingRecovery={id:rec.id,code,secret,record:rec};$('createDialog').close();$('recoveryCodeDisplay').textContent=code;$('confirmRecoverySecret').value='';$('recoveryDialog').showModal();$('createForm').reset();}catch(err){$('createMessage').textContent='Không tạo được kho. Hãy thử lại trên trình duyệt hỗ trợ mã hóa.'}}
async function finishRecovery(){if(!pendingRecovery){toast('Không còn phiên tạo kho. Hãy tạo lại kho.');return}if(!$('confirmRecoverySecret').value||$('confirmRecoverySecret').value!==pendingRecovery.secret){toast('Bí mật khôi phục nhập lại chưa khớp.');return}const rec=pendingRecovery.record;if(records.some(r=>r.id===rec.id||r.label.toLowerCase()===rec.label.toLowerCase())){toast('Kho bị trùng thông tin. Hãy tạo lại với tên khác.');return}records.push(rec);try{persist()}catch(err){records=records.filter(r=>r.id!==rec.id);$('createMessage').textContent='Không lưu được kho. Dữ liệu hiện có vẫn được giữ nguyên. Hãy kiểm tra dung lượng thiết bị.';toast('Không lưu được kho; mã khôi phục vẫn đang hiển thị.');return}const id=rec.id;pendingRecovery=null;$('recoveryCodeDisplay').textContent='';$('confirmRecoverySecret').value='';$('recoveryDialog').close();show(id);toast('Đã tạo kho. Hãy mở khóa để bắt đầu.')}
async function unlock(){const p=$('masterPassword').value;if(!p)return $('unlockMessage').textContent='Hãy nhập mật khẩu chính.';$('unlockBtn').disabled=true;try{const key=await derive(p,un64(active.masterSalt)),raw=await unwrap(active.masterWrap,key),k=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']),data=await openSeal(active.dataBox,k);if(!data||!validEntries(data.entries))throw Error('invalid');dek=k;dekRaw=raw;entries=data.entries;enterVault();}catch{$('unlockMessage').textContent='Không mở được kho. Mật khẩu có thể sai hoặc dữ liệu bị lỗi.'}finally{$('unlockBtn').disabled=false}}
function enterVault(){
  $('unlockScreen').hidden=true;$('vaultScreen').hidden=false;$('activeVaultTitle').textContent=active.label;
  $('vaultMeta').textContent='Kho cá nhân được mã hóa • tự khóa sau 5 phút không hoạt động';
  $('lockBtn').hidden=false;$('masterPassword').value='';status('Đã mở khóa • mã hóa AES-GCM');
  render();resetIdleTimer();
  if(tabChannel)tabChannel.postMessage({type:'vault-open',id:active.id,at:Date.now()});
}
function validEntry(x){
  return !!x&&typeof x.id==='string'&&x.id.length>0&&x.id.length<=100&&
    typeof x.service==='string'&&x.service.length>0&&x.service.length<=160&&
    typeof x.username==='string'&&x.username.length<=320&&
    typeof x.password==='string'&&x.password.length<=4096&&
    typeof x.category==='string'&&x.category.length<=80&&
    typeof x.website==='string'&&x.website.length<=2048&&
    typeof x.notes==='string'&&x.notes.length<=5000;
}
function validEntries(list){
  if(!Array.isArray(list)||list.length>5000||!list.every(validEntry))return false;
  const ids=new Set();
  for(const item of list){if(ids.has(item.id))return false;ids.add(item.id);}
  return true;
}
async function save(){
  if(!dek||!active)throw Error('Kho chưa mở khóa');
  if(!storageHealthy)throw Error('Bộ nhớ đang lỗi; đã chặn lưu.');
  const rawNow=localStorage.getItem(STORE);
  if(rawNow===null){storageHealthy=false;storageError='Không tìm thấy kho gốc trong bộ nhớ. Hãy kiểm tra xem dữ liệu trình duyệt có bị xóa hay không.';throw Error(storageError);}
  let current;
  try{current=JSON.parse(rawNow);if(!Array.isArray(current)||current.length>100||!current.every(validRecord))throw new Error('invalid storage')}catch{storageHealthy=false;storageError='Dữ liệu lưu trữ bị lỗi; đã chặn ghi.';throw Error(storageError);}
  const disk=current.find(r=>r.id===active.id);
  if(!disk||JSON.stringify(disk)!==activeBaseline)throw Error('Kho đã thay đổi ở một tab hoặc cửa sổ khác. Đã chặn ghi đè; hãy khóa và mở lại kho.');
  const previous=active.dataBox;
  const next=await seal({entries},dek);
  active.dataBox=next;
  try{persist();activeBaseline=JSON.stringify(active);}
  catch(err){active.dataBox=previous;throw err;}
}
function render(){const q=$('search').value.toLowerCase(),filtered=entries.filter(x=>[x.service,x.username,x.category,x.website].join(' ').toLowerCase().includes(q));$('countAll').textContent=entries.length;$('countGroups').textContent=new Set(entries.map(x=>x.category)).size;const w=$('entries');w.replaceChildren();if(!filtered.length){const d=document.createElement('div');d.className='empty';d.textContent=entries.length?'Không tìm thấy tài khoản phù hợp.':'Kho đang trống. Hãy thêm tài khoản đầu tiên.';w.append(d);return}filtered.sort((a,b)=>a.service.localeCompare(b.service,'vi')).forEach(item=>{const el=document.createElement('article');el.className='entry';const icon=document.createElement('div');icon.className='entry-icon';icon.textContent=(item.service||'?').slice(0,1).toUpperCase();const main=document.createElement('div');main.className='entry-main';const name=document.createElement('b');name.textContent=item.service;const sub=document.createElement('small');sub.textContent=[item.username||'Chưa có tên đăng nhập',item.category].filter(Boolean).join(' • ');main.append(name,sub);const actions=document.createElement('div');actions.className='entry-actions';const edit=document.createElement('button');edit.className='secondary';edit.textContent='Sửa';edit.onclick=()=>openEntry(item.id);const copy=document.createElement('button');copy.className='secondary';copy.textContent='Sao chép';copy.onclick=()=>copyPass(item.password);const del=document.createElement('button');del.className='danger';del.textContent='Xóa';del.setAttribute('aria-label','Xóa tài khoản '+item.service);del.onclick=()=>openDeleteEntry(item.id);actions.append(edit,copy,del);el.append(icon,main,actions);w.append(el)})}
let deleteEntryTargetId=null;
function openDeleteEntry(id){
  const target=entries.find(x=>x.id===id);
  if(!target||!dek||!active)return;
  deleteEntryTargetId=id;
  $('deleteEntryTitle').textContent='Xóa tài khoản “'+target.service+'”?';
  $('deleteEntryMessage').textContent='';
  $('deleteEntryDialog').showModal();
}
async function confirmDeleteEntry(){
  const id=deleteEntryTargetId;
  if(!id||!dek||!active)return;
  const target=entries.find(x=>x.id===id);
  if(!target){$('deleteEntryMessage').textContent='Không tìm thấy tài khoản này trong kho.';return;}
  const previous=entries.map(v=>({...v}));
  entries=entries.filter(x=>x.id!==id);
  try{
    await save();
    $('deleteEntryDialog').close();
    deleteEntryTargetId=null;
    render();
    toast('Đã xóa tài khoản khỏi kho.');
  }catch(err){
    entries=previous;
    render();
    $('deleteEntryMessage').textContent='Không xóa được. Danh sách cũ đã được khôi phục; hãy thử lại.';
  }
}
function randomInt(max){const limit=Math.floor(256/max)*max;let b;do{b=rand(1)[0]}while(b>=limit);return b%max}
function generateStrongPassword(length=20){
 const sets=['ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnopqrstuvwxyz','23456789','!@#$%^&*_-+=?'];
 const all=sets.join('');
 const pick=set=>randomFromAlphabet(1,set);
 const chars=sets.map(pick);
 while(chars.length<length) chars.push(pick(all));
 for(let i=chars.length-1;i>0;i--){const j=randomInt(i+1);[chars[i],chars[j]]=[chars[j],chars[i]];}
 return chars.join('');
}
function openEntry(id){const x=id?entries.find(a=>a.id===id):null;$('entryForm').reset();$('entryId').value=x?.id||'';$('dialogTitle').textContent=x?'Chỉnh sửa tài khoản':'Thêm tài khoản';$('service').value=x?.service||'';$('category').value=x?.category||'Mạng xã hội';$('website').value=x?.website||'';$('username').value=x?.username||'';$('entryPassword').value=x?.password||'';$('notes').value=x?.notes||'';$('entryDialog').showModal()}
async function saveEntry(e){e.preventDefault();const id=$('entryId').value||crypto.randomUUID(),x={id,service:$('service').value.trim(),category:$('category').value,website:$('website').value.trim(),username:$('username').value.trim(),password:$('entryPassword').value,notes:$('notes').value.trim()};if(!x.service||x.service.length>160||x.username.length>320||x.password.length>4096||x.website.length>2048||x.notes.length>5000){toast('Một hoặc nhiều trường vượt giới hạn cho phép.');return}const previous=entries.map(v=>({...v})),i=entries.findIndex(a=>a.id===id);if(i<0)entries.push(x);else entries[i]=x;try{await save();$('entryDialog').close();clearSensitiveInputs();render();toast('Đã lưu và mã hóa')}catch{entries=previous;render();toast('Không lưu được. Dữ liệu cũ được giữ nguyên. Hãy xuất dung lượng hoặc kiểm tra bộ nhớ thiết bị.')}}
async function copyPass(p){
  try{
    await navigator.clipboard.writeText(p);lastCopiedPassword=p;
    if(clipboardTimer)clearTimeout(clipboardTimer);
    clipboardTimer=setTimeout(async()=>{
      try{if((await navigator.clipboard.readText())===p)await navigator.clipboard.writeText('');}catch{}
      if(lastCopiedPassword===p)lastCopiedPassword=null;
      clipboardTimer=null;
    },30000);
    toast('Đã sao chép. Ứng dụng sẽ thử xóa clipboard sau 30 giây nếu trình duyệt cho phép.');
  }catch{toast('Trình duyệt không cho phép sao chép');}
}
async function tryClearClipboard(){
  const copied=lastCopiedPassword;
  if(!copied||!navigator.clipboard?.readText||!navigator.clipboard?.writeText)return;
  try{if(await navigator.clipboard.readText()===copied)await navigator.clipboard.writeText('');}catch{}
}
let lastCopiedPassword=null;
function lock(message='Kho đã khóa.'){
  if(typeof message!=='string')message='Kho đã khóa.';
  if(!active||!dek)return;
  stopIdleTimer();if(clipboardTimer){clearTimeout(clipboardTimer);clipboardTimer=null;}tryClearClipboard();lastCopiedPassword=null;
  dek=null;dekRaw=null;entries=[];
  clearSensitiveInputs();clearEntryDOM();
  if($('entryDialog').open)$('entryDialog').close();
  if($('deleteEntryDialog').open)$('deleteEntryDialog').close();
  deleteEntryTargetId=null;
  $('vaultScreen').hidden=true;$('unlockScreen').hidden=false;
  $('unlockMessage').textContent=message||'Kho đã khóa.';$('lockBtn').hidden=true;
  status('Kho đã khóa');
  if(tabChannel)tabChannel.postMessage({type:'vault-locked',id:active.id,at:Date.now()});
}
async function exportOne(){try{await save();download({app:'Bắp Thối',format:'vault-backup',version:4,vault:active},'Bap-Thoi-'+safeName(active.label)+'-backup.json')}catch{toast('Không xuất được bản sao lưu')}}
function safeName(s){return s.toLowerCase().replace(/[^a-z0-9-]+/g,'-').slice(0,24)||'vault'}function download(obj,name){const u=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'})),a=document.createElement('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1500);toast('Đã xuất tệp sao lưu mã hóa')}
function exportAll(){if(!storageHealthy){toast('Không thể xuất vì dữ liệu lưu trữ đang lỗi.');return;}download({app:'Bắp Thối',format:'multi-vault-backup',version:4,vaults:records},'Bap-Thoi-all-vaults-backup.json')}
async function importFile(file){if(!file)return;if(!storageHealthy){$('managerMessage').textContent='Bộ nhớ đang lỗi. Không thể nhập dữ liệu để tránh ghi đè.';$('importFile').value='';return;}try{if(file.size>30*1024*1024)throw Error('Tệp vượt quá 30 MB.');const o=JSON.parse(await file.text());let incoming=[];if(o?.version===4&&o.format==='vault-backup'&&validRecord(o.vault))incoming=[o.vault];else if(o?.version===4&&o.format==='multi-vault-backup'&&Array.isArray(o.vaults)&&o.vaults.length<=100&&o.vaults.every(validRecord))incoming=o.vaults;else throw Error('Tệp không đúng định dạng hoặc có dữ liệu kho không hợp lệ.');const next=records.map(r=>r),seen=new Set(next.map(r=>r.id));let added=0;for(const source of incoming){const r=structuredClone(source);if(seen.has(r.id)){r.id=crypto.randomUUID();r.label=(r.label+' (bản nhập)').slice(0,40);while(next.some(x=>x.label.toLowerCase()===r.label.toLowerCase()))r.label=('Kho nhập '+(added+1)).slice(0,40)}if(next.some(x=>x.label.toLowerCase()===r.label.toLowerCase()))r.label=('Kho nhập '+crypto.randomUUID().slice(0,8)).slice(0,40);seen.add(r.id);next.push(r);added++}if(next.length>100)throw Error('Ứng dụng giới hạn tối đa 100 kho.');const old=records;records=next;try{persist()}catch(err){records=old;throw Error('Không đủ dung lượng để nhập. Các kho hiện tại vẫn được giữ nguyên.')}renderList();$('managerMessage').textContent='Đã nhập '+added+' kho. Hãy mở từng kho và kiểm tra.';toast('Đã nhập '+added+' kho.')}catch(e){$('managerMessage').textContent=e.message||'Không đọc được tệp.'}finally{$('importFile').value=''}}
async function recover(){const code=$('recoveryCodeInput').value.trim().replace(/[\s-]/g,'').toUpperCase(),secret=$('recoverySecretInput').value,p=$('resetMaster1').value,p2=$('resetMaster2').value;if(!validCredential(p)){$('recoverMessage').textContent=credentialHint('Mật khẩu chính mới');return}if(p!==p2){$('recoverMessage').textContent='Hai ô mật khẩu mới không khớp.';return}try{const key=await derive(code+'|'+secret,un64(active.recoverySalt)),raw=await unwrap(active.recoveryWrap,key),newDek=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']),data=await openSeal(active.dataBox,newDek);if(!data||!validEntries(data.entries))throw Error('invalid');const newSalt=rand(16),newKey=await derive(p,newSalt),oldSalt=active.masterSalt,oldWrap=active.masterWrap;active.masterSalt=b64(newSalt);active.masterWrap=await wrap(raw,newKey);try{persist()}catch(err){active.masterSalt=oldSalt;active.masterWrap=oldWrap;throw err}dekRaw=raw;dek=newDek;entries=data.entries;activeBaseline=JSON.stringify(active);$('recoverFormDialog').close();enterVault();toast('Đã đặt lại mật khẩu chính. Mã khôi phục vẫn giữ nguyên.')}catch{$('recoverMessage').textContent='Không khôi phục được. Hãy kiểm tra chính xác cả mã và bí mật khôi phục.'}}
async function changeMaster(e){if(e)e.preventDefault();if(!dek||!active||!dekRaw)return toast('Hãy mở khóa kho trước.');const current=$('changeCurrentMaster').value,next=$('changeNewMaster').value,confirm=$('changeNewMaster2').value;if(!current)return $('changeMasterMessage').textContent='Hãy nhập mật khẩu chính hiện tại.';if(!validCredential(next))return $('changeMasterMessage').textContent=credentialHint('Mật khẩu chính mới');if(next!==confirm)return $('changeMasterMessage').textContent='Hai ô mật khẩu mới không khớp.';if(next===current)return $('changeMasterMessage').textContent='Mật khẩu mới phải khác mật khẩu hiện tại.';const oldSalt=active.masterSalt,oldWrap=active.masterWrap;let currentVerified=false;try{const currentKey=await derive(current,un64(active.masterSalt)),verifiedRaw=await unwrap(active.masterWrap,currentKey);currentVerified=true;let diff=verifiedRaw.length^dekRaw.length;for(let i=0;i<Math.max(verifiedRaw.length,dekRaw.length);i++)diff|=(verifiedRaw[i]||0)^(dekRaw[i]||0);if(diff!==0)throw Error('Mật khẩu hiện tại không đúng.');const salt=rand(16),key=await derive(next,salt);active.masterSalt=b64(salt);active.masterWrap=await wrap(dekRaw,key);await save();$('changeMasterDialog').close();$('changeMasterForm').reset();$('changeMasterMessage').textContent='';toast('Đã đổi mật khẩu chính. Mã khôi phục không thay đổi.')}catch(err){active.masterSalt=oldSalt;active.masterWrap=oldWrap;$('changeMasterMessage').textContent=(!currentVerified||err?.message==='Mật khẩu hiện tại không đúng.')?'Mật khẩu hiện tại không đúng.':'Không đổi được mật khẩu. Cấu hình cũ vẫn được giữ nguyên.'}}
function showRecoveryInfo(){ $('infoTitle').textContent=active.label;$('infoBody').textContent='Mã khôi phục không được lưu ở dạng đọc được. Để khôi phục, cần cả mã tự động đã nhận khi tạo kho và bí mật khôi phục tự đặt. Nếu mất một trong hai, ứng dụng không thể khôi phục dữ liệu.';$('infoDialog').showModal() }
function openDeleteVault(id){const target=records.find(r=>r.id===id);if(!target)return;deleteTargetId=id;$('deleteVaultTitle').textContent='Xóa kho “'+target.label+'”?';$('deleteVaultPhrase').value='';$('deleteVaultMessage').textContent='';$('deleteVaultDialog').showModal()}
function deleteVault(){if(!active)return;openDeleteVault(active.id)}
function confirmDeleteVault(){if($('deleteVaultPhrase').value.trim()!=='XOA KHO VINH VIEN'){$('deleteVaultMessage').textContent='Cụm từ xác nhận chưa chính xác.';return}const target=records.find(r=>r.id===deleteTargetId);if(!target){$('deleteVaultMessage').textContent='Không tìm thấy kho cần xóa.';return}const oldRecords=records;records=records.filter(r=>r.id!==deleteTargetId);try{persist()}catch{records=oldRecords;$('deleteVaultMessage').textContent='Không xóa được do bộ nhớ trình duyệt gặp lỗi. Kho vẫn được giữ nguyên.';return}if(active&&active.id===deleteTargetId){stopIdleTimer();dek=null;dekRaw=null;entries=[];clearSensitiveInputs();if($('entryDialog').open)$('entryDialog').close();active=null}$('deleteVaultDialog').close();deleteTargetId=null;manager();toast('Đã xóa kho khỏi bộ nhớ ứng dụng. Tệp sao lưu bên ngoài được giữ nguyên.')}
function init(){
  load();
  if('BroadcastChannel'in window){
    tabChannel=new BroadcastChannel('iphone20promax-private-vault');
    tabChannel.onmessage=e=>{
      const m=e.data;
      if(!m||!active||!dek||m.id!==active.id)return;
      if(m.type==='vault-open')lock('Kho đã được mở ở tab khác. Tab này đã tự khóa để tránh ghi đè.');
    };
  }
  window.addEventListener('storage',e=>{
    if(e.key!==STORE&&e.key!==null)return;
    if(dek)lock('Dữ liệu kho đã thay đổi ở cửa sổ khác. Kho đã tự khóa để tránh ghi đè.');
    if(e.key===null||e.newValue===null){records=[];storageHealthy=false;storageError='Dữ liệu kho đã bị xóa khỏi bộ nhớ ở cửa sổ khác. Không thể tự phục hồi dữ liệu đã mất.';renderList();return;}
    load();renderList();
  });
  renderList();installActivityWatchers();$('createVaultBtn').onclick=()=>$('createDialog').showModal();$('closeCreate').onclick=()=>$('createDialog').close();$('createForm').onsubmit=createVault;$('finishRecoveryBtn').onclick=finishRecovery;$('unlockBtn').onclick=unlock;$('backManagerBtn').onclick=manager;$('recoverBtn').onclick=()=>$('recoverFormDialog').showModal();$('cancelRecover').onclick=()=>$('recoverFormDialog').close();$('recoverForm').onsubmit=e=>{e.preventDefault();recover()};$('importBtn').onclick=()=>$('importFile').click();$('importFile').onchange=e=>importFile(e.target.files[0]);$('exportAllBtn').onclick=exportAll;$('addBtn').onclick=()=>openEntry();$('entryForm').onsubmit=saveEntry;$('closeDialog').onclick=()=>$('entryDialog').close();$('cancelEntry').onclick=()=>$('entryDialog').close();$('search').oninput=render;$('exportBtn').onclick=exportOne;$('lockBtn').onclick=()=>lock();$('lockVaultBtn').onclick=()=>lock();$('changeMasterBtn').onclick=()=>{$('changeMasterForm').reset();$('changeMasterMessage').textContent='';$('changeMasterDialog').showModal()};$('changeMasterForm').onsubmit=changeMaster;const closeChangeMaster=()=>{$('changeMasterDialog').close();$('changeMasterForm').reset();clearSensitiveInputs()};$('cancelChangeMaster').onclick=closeChangeMaster;$('closeChangeMaster').onclick=closeChangeMaster;$('recoveryDialog').addEventListener('cancel',e=>{e.preventDefault();toast('Hãy xác nhận đã lưu mã khôi phục trước khi đóng cửa sổ này.')});$('recoveryInfoBtn').onclick=showRecoveryInfo;$('closeInfo').onclick=()=>$('infoDialog').close();$('deleteVaultBtn').onclick=()=>deleteVault();$('cancelDeleteVault').onclick=()=>{$('deleteVaultDialog').close();deleteTargetId=null};$('confirmDeleteVault').onclick=()=>confirmDeleteVault();$('cancelDeleteEntry').onclick=()=>{$('deleteEntryDialog').close();deleteEntryTargetId=null};$('confirmDeleteEntry').onclick=confirmDeleteEntry;installPasswordVisibilityToggles();$('togglePassword').onclick=()=>{$('entryPassword').type=$('entryPassword').type==='password'?'text':'password';$('togglePassword').textContent=$('entryPassword').type==='password'?'Hiện':'Ẩn'};$('generatePassword').onclick=()=>{$('entryPassword').value=generateStrongPassword();$('entryPassword').type='text';$('togglePassword').textContent='Ẩn';toast('Đã tạo mật khẩu ngẫu nhiên 20 ký tự');};if('serviceWorker'in navigator)navigator.serviceWorker.register('./sw.js').catch(()=>{});}
init();
