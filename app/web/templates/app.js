"use strict";
const $ = id => document.getElementById(id);
/* progress bar + button spinner + toasts */
let inflight=0;
function busyBar(d){ inflight=Math.max(0,inflight+d); $('bar').classList.toggle('on',inflight>0); }
function toast(text,kind){ const t=document.createElement('div'); t.className='toast '+(kind||''); t.textContent=text;
  $('toasts').append(t); setTimeout(()=>{ t.style.opacity='0'; t.style.transition='opacity .3s'; setTimeout(()=>t.remove(),300); }, kind==='err'?6000:3000); }
/* password re-entry dialog for risky actions (step-up authentication) */
function askPassword(title, detail){
  return new Promise(resolve=>{
    const prev=document.activeElement;
    const inp=h('input',{type:'password',autocomplete:'current-password',id:'reauthPw','aria-label':'Your password'});
    const err=h('div',{class:'hint',style:'color:var(--bad);min-height:1.2em'});
    const done=v=>{ ov.remove(); document.removeEventListener('keydown',onKey,true); if(prev&&prev.focus) prev.focus(); resolve(v); };
    const ok=h('button',{type:'button',onclick:()=>{ if(!inp.value){ err.textContent='Enter your password.'; return; } done(inp.value); }},'Confirm');
    const no=h('button',{type:'button',class:'sec',onclick:()=>done(null)},'Cancel');
    const box=h('div',{class:'modal',role:'dialog','aria-modal':'true','aria-labelledby':'reauthTitle'},
      h('h2',{id:'reauthTitle'},title),h('p',{class:'hint'},detail||'For safety, type your password again to confirm.'),
      h('label',{for:'reauthPw'},'Your password'),inp,err,h('div',{style:'text-align:right'},no,ok));
    const ov=h('div',{class:'overlay'},box);
    const onKey=e=>{ if(e.key==='Escape'){ e.preventDefault(); done(null); } else if(e.key==='Enter'&&document.activeElement===inp){ e.preventDefault(); ok.click(); } };
    document.addEventListener('keydown',onKey,true); document.body.append(ov); inp.focus();
  });
}
/* any <button> whose click handler is async shows a spinner until it finishes */
document.addEventListener('click',e=>{ const b=e.target.closest('button'); if(!b||b.classList.contains('busy')) return;
  b.dataset.t=Date.now(); setTimeout(()=>{ if(inflight>0 && Date.now()-b.dataset.t<4000) b.classList.add('busy'); },150);
  const clear=()=>b.classList.remove('busy'); let n=0; const iv=setInterval(()=>{ if(inflight===0||++n>200){ clearInterval(iv); clear(); } },100); },true);
function h(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const [k,v] of Object.entries(attrs||{})){
    if (k==='class') e.className=v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k,v);
  }
  for (const c of kids.flat()){ if (c==null||c===false) continue; e.append(c.nodeType?c:document.createTextNode(String(c))); }
  return e;
}
function addAll(el,...kids){ kids.flat().forEach(k=>{ if(k!=null&&k!==false) el.append(k); }); return el; }
function clear(el){ while(el.firstChild) el.removeChild(el.firstChild); }
function setMsg(id, kind, text){ const m=$(id); m.className='msg '+kind; m.textContent=text; if(kind==='ok') toast(text.length>110?text.slice(0,107)+'...':text,'ok'); m.scrollIntoView({block:'nearest'}); }
function hideMsg(id){ const m=$(id); m.className='msg'; m.textContent=''; }
function kv(obj){ // two-column table from an object (nested objects flattened)
  const rows=[];
  (function walk(o,prefix){ for (const [k,v] of Object.entries(o)){
    if (v && typeof v==='object' && !Array.isArray(v)) walk(v,prefix+k+'.');
    else rows.push(h('tr',{},h('th',{},prefix+k),h('td',{class:'mono'},Array.isArray(v)?v.join(', '):(v===null?'-':String(v))))); } })(obj,'');
  return h('table',{},h('tbody',{},rows));
}
function fmtDate(v){ if(!v) return '-'; const d=new Date(v); if(isNaN(d)) return String(v);
  return d.toLocaleDateString(undefined,{year:'numeric',month:'short',day:'numeric',timeZone:'UTC'}); }
function emptyState(title,text){ return h('div',{class:'empty'},h('div',{class:'emptyic','aria-hidden':'true'}),h('b',{},title),h('div',{},text)); }
const NICE={doc_id:'Document id',doc_type:'Type',licence_number:'Document number',passport_number:'Passport number',id_number:'ID number',card_number:'Card number',
  family_name:'Family name',given_names:'Given names',date_of_birth:'Date of birth',licence_classes:'Classes',issue_date:'Issued',expiry_date:'Expires',
  height_cm:'Height (cm)',eye_colour:'Eye colour',kid:'Key id',signed_at:'Signed',timestamp_authority:'Timestamp authority',timestamped_at:'Timestamped',
  age_over_18:'Over 18',holder_id:'Holder id',status:'Status',qr_version:'QR version',vault_pdf:'Stored file',issued_by:'Issued by',age_over_19:'Over 19',age_over_21:'Over 21',age_years:'Age'};
function niceKey(k){ const last=k.split('.').pop(); return NICE[last]||(last.charAt(0).toUpperCase()+last.slice(1).replace(/_/g,' ')); }
function niceVal(k,v){ if(v===true) return 'Yes'; if(v===false) return 'No'; if(v==null) return '-'; if(Array.isArray(v)) return v.join(', ');
  if(k.endsWith('doc_type')) return DOC_NAMES[v]||v; if(k==='status') return String(v).charAt(0)+String(v).slice(1).toLowerCase(); if(/(_at|_date)$/.test(k)&&/^\d{4}-\d\d-\d\d/.test(v)) return fmtDate(v); if((k.endsWith('tsa')||k.endsWith('timestamp_authority'))&&/dev\s*tsa|dev timestamp authority/i.test(String(v))) return 'Akshat TSA'; return String(v); }
function kvNice(obj){ const dl=h('dl',{class:'kvn'});
  (function walk(o,p){ for(const [k,v] of Object.entries(o)){ if(v&&typeof v==='object'&&!Array.isArray(v)) walk(v,p+k+'.');
    else { const full=p+k; dl.append(h('dt',{},niceKey(full)),h('dd',{class:/(^|\.)(doc_id|kid|holder_id|key_id)$/.test(full)?'mono':''},niceVal(full,v))); } } })(obj,'');
  return dl; }
function errText(b){ if(!b) return 'Request failed'; if(typeof b==='string') return b;
  return b.detail||b.title||b.message||JSON.stringify(b); }
function saveBlob(blob,name){ const a=h('a',{href:URL.createObjectURL(blob),download:name}); document.body.append(a); a.click(); a.remove(); }
function copyBtn(text,label){ // toast on copy
   return h('button',{class:'sec',style:'margin:0 0 0 .5rem;padding:.15rem .5rem;font-size:.78rem',
  onclick:e=>{navigator.clipboard.writeText(text).then(()=>{e.target.textContent='Copied'; setTimeout(()=>e.target.textContent=label||'Copy',1200)})}},label||'Copy'); }

/* ---------- state + API ---------- */
const S = {access:null, refresh:null, role:null, username:null, secrets:{}, issued:[]};
async function rawApi(path, opts={}){
  // the button that started this request shows a spinner and cannot be pressed twice
  const btn=document.activeElement, isBtn=btn&&btn.tagName==='BUTTON'&&!btn.closest('nav')&&!btn.closest('.modal');
  if(isBtn){ btn.classList.add('busy'); btn.setAttribute('aria-busy','true'); }
  try{ return await _rawApi(path, opts); } finally { if(isBtn){ btn.classList.remove('busy'); btn.removeAttribute('aria-busy'); } }
}
async function _rawApi(path, opts={}){
  opts.headers = Object.assign({}, opts.headers||{});
  if (S.access) opts.headers['Authorization']='Bearer '+S.access;
  let r; busyBar(1);
  try { r = await fetch(path, opts); } catch(e){ busyBar(-1); return {ok:false,status:0,body:{detail:'Cannot reach the server. Check your connection and try again.'}}; }
  const ct = r.headers.get('content-type')||'';
  const isJson = ct.startsWith('application/json') || ct.includes('+json');
  const body = isJson ? await r.json().catch(()=>null) : (ct.startsWith('text/')? await r.text() : await r.blob());
  busyBar(-1);
  if(r.status===429) return {ok:false,status:429,body:{detail:'Too many attempts. Please wait a minute and try again.'},headers:r.headers};
  return {ok:r.ok,status:r.status,body,headers:r.headers};
}
async function api(path, opts={}){
  let r = await rawApi(path, opts);
  if (r.status===401 && S.refresh && !path.includes('/auth/')){
    const rr = await rawApi('/api/v1/auth/refresh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({refresh_token:S.refresh})});
    if (rr.ok){ S.access=rr.body.access_token; S.refresh=rr.body.refresh_token; r = await rawApi(path, opts); }
    else { endSession(); showTab('login'); setMsg('loginMsg','info','Your session expired. Please log in again.'); }
  }
  return r;
}
const jsonPost = (path,obj)=>api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});

/* ---------- TOTP (RFC 6238) so the page can make its own codes ---------- */
function b32decode(s){ const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; s=s.replace(/[\s=-]/g,'').toUpperCase(); let bits='';
  for (const c of s){ const i=A.indexOf(c); if(i<0) throw new Error('bad secret'); bits+=i.toString(2).padStart(5,'0'); }
  const out=[]; for(let i=0;i+8<=bits.length;i+=8) out.push(parseInt(bits.slice(i,i+8),2)); return new Uint8Array(out); }
async function totpNow(secret,period){
  period=period||30;
  if (!(window.crypto&&crypto.subtle)) throw new Error('needs http://localhost (secure context)');
  const key = await crypto.subtle.importKey('raw', b32decode(secret), {name:'HMAC',hash:'SHA-1'}, false, ['sign']);
  const ctr = Math.floor(Date.now()/(period*1000)); const buf=new ArrayBuffer(8); new DataView(buf).setUint32(4, ctr>>>0); new DataView(buf).setUint32(0, Math.floor(ctr/4294967296));
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf)); const o=mac[19]&15;
  const n=((mac[o]&127)<<24)|(mac[o+1]<<16)|(mac[o+2]<<8)|mac[o+3]; return String(n%1000000).padStart(6,'0'); }
async function tickHelper(){
  const sec=$('hsecret').value.trim(); const now=Math.floor(Date.now()/1000);
  if(!sec){ $('hcode').textContent='------'; $('hcode1h').textContent='------'; $('hleft').textContent=''; $('hleft1h').textContent=''; return; }
  const mins=m=>m>=60?Math.ceil(m/60)+' min':m+' s';
  try{ $('hcode').textContent=await totpNow(sec,30); $('hleft').textContent='(changes in '+(30-now%30)+' s)';
       $('hcode1h').textContent=await totpNow(sec,3600); $('hleft1h').textContent='(changes in '+mins(3600-now%3600)+')'; }
  catch(e){ $('hcode').textContent='------'; $('hcode1h').textContent='------'; $('hleft').textContent=e.message; $('hleft1h').textContent=''; }
}
setInterval(tickHelper,1000);

/* ---------- tabs + role gating ---------- */
const TABS=[['login','Sign in'],['admin','Admin'],['officer','Officer'],['holder','Holder'],['keys','Password'],['verify','Verify']];
function showTab(id){ for(const [t] of TABS){ $('tab-'+t).classList.toggle('on',t===id); }
  [...$('tabs').children].forEach((b,i)=>{ const on=TABS[i][0]===id; b.classList.toggle('on',on); if(on) b.setAttribute('aria-current','page'); else b.removeAttribute('aria-current'); });
  if(id!=='verify'&&typeof camStop==='function'&&camStream) camStop('');
  if(id==='holder'&&S.role==='holder') loadMyDocs();
  if(id==='admin'&&S.role==='admin'){ loadKeyList(); loadUsers(); loadSigningKeys(); } }
TABS.forEach(([id,label])=>$('tabs').append(h('button',{onclick:()=>showTab(id)},h('span',{class:'ic'},label[0]),label)));
const QUICK={
  none:{t:'Welcome',d:'',acts:[
    ['V','Verify a document','PDF, QR or camera','verify',null],['H','My documents','Sign in or activate','holder',null]]},
  admin:{t:'Admin',d:'',acts:[
    ['A','Create an account','New admin or officer','admin','Create an admin or officer account'],['R','Signing key','Rotate the issuing key','admin','Rotate the issuing signing key'],
    ['T','Audit trail','Search the log','admin','Audit trail'],['K','Password','Change your password','keys',null]]},
  officer:{t:'Officer',d:'',acts:[
    ['I','Issue a document','New signed document','officer',null],['F','Find a document','Look up or revoke','officer','Find a document'],['K','Password','Change your password','keys',null]]},
  holder:{t:'My documents',d:'',acts:[
    ['D','My documents','Download or share','holder','My documents'],['V','Verify','Check a document','verify',null],['K','Password','Change your password','keys',null]]}};
function goTo(tab,heading){ showTab(tab);
  setTimeout(()=>{ let el=null; if(heading){ el=[...document.querySelectorAll('#tab-'+tab+' h2')].find(x=>x.textContent.includes(heading)); el=el&&el.closest('.card'); }
    (el||$('tab-'+tab)).scrollIntoView({behavior:'smooth',block:'start'}); if(el){ el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash'); } },60); }
function renderHero(){ const q=QUICK[S.role||'none'], box=$('roleTip'); box.innerHTML='';
  const hero=h('div',{class:'hero'},h('div',{},h('h2',{},q.t+(S.username?', '+S.username:'')),q.d?h('p',{},q.d):null),
    h('div',{class:'actions'},q.acts.map(a=>h('button',{class:'action',onclick:()=>goTo(a[3],a[4])},h('div',{class:'ico'},a[0]),h('b',{},a[1]),h('span',{},a[2])))));
  box.append(hero); }
const TAB_ROLES={login:null,admin:['admin'],officer:['officer'],holder:['holder'],keys:['admin','officer','holder'],verify:undefined};
function applyRole(){
  const kids=[...$('tabs').children];
  TABS.forEach(([id],i)=>{ const allow=TAB_ROLES[id]; let show=true;
    if(id==='login') show=!S.role; else if(id==='holder') show=!S.role||S.role==='holder'; else if(allow) show=!!S.role&&allow.includes(S.role);  // only tabs that fit who is logged in (the server enforces access anyway)
    kids[i].style.display=show?'':'none';
    if(id==='holder'&&kids[i].lastChild) kids[i].lastChild.textContent=S.role==='holder'?'My documents':'Holder'; });
  renderHero();
  const chip=$('rolechip'); chip.style.display=S.role?'':'none'; chip.textContent=S.role||'';
  $('who').textContent = S.role? S.username : 'Not signed in';
  $('logoutBtn').style.display = S.role?'':'none';
  for (const r of ['admin','officer','holder']){
    const ok = S.role===r; $('gate-'+r).style.display=(ok||r==='holder')?'none':''; $('body-'+r).style.display=ok?'':'none'; }
  const inH=S.role==='holder'; $('holderAuthCard').style.display=inH?'none':''; $('docLoginCard').style.display=inH?'none':'';
  $('gate-keys').style.display=S.role?'none':''; $('body-keys').style.display=S.role?'':'none';
}
function endSession(){ S.access=S.refresh=S.role=S.username=null; S.otp=null; $('otpBox').style.display='none'; $('totpWrap').style.display='none'; $('totp').value=''; placeOtp('loginBtn'); applyRole(); }
document.querySelectorAll('.msg').forEach(m=>{ m.setAttribute('role','status'); m.setAttribute('aria-live','polite'); });
$('logoutBtn').onclick = async()=>{ if(S.refresh) await jsonPost('/api/v1/auth/logout',{refresh_token:S.refresh}); endSession(); showTab('login'); setMsg('loginMsg','info','Logged out.'); };

/* ---------- login ---------- */
async function doLogin(user, pass, codeOverride, secretKey){
  const lb={username:user,password:pass}; if(secretKey) lb.secret_key=secretKey;  // holders must send their secret key
  let r = await jsonPost('/api/v1/auth/login',lb);
  if (r.ok && r.body.mfa_required && r.body.mfa_kind==='otp'){
    S.otp={token:r.body.mfa_token,user};
    return {ok:false,otp:true,period:r.body.mfa_period_s,body:{detail:r.body.sent_to.email?'Codes sent to '+r.body.sent_to.email+' and '+r.body.sent_to.phone+'.':'A code was sent to '+r.body.sent_to.phone+'.'},single:!r.body.sent_to.email};
  }
  if (r.ok && r.body.mfa_required){
    let code = codeOverride || $('totp').value.trim();
    const hs=$('hsecret').value.trim();  // code helper: if a secret was pasted, make the right code (30 s admin / 1 h officer) automatically
    if(!code && hs){ try{ code=await totpNow(hs,r.body.mfa_period_s||30); }catch(e){} }
    if (!code){ $('totpWrap').style.display=''; $('totp').focus(); return {ok:false,needCode:true,body:{detail:'Enter your authenticator code.'}}; }
    r = await jsonPost('/api/v1/auth/mfa/verify',{mfa_token:r.body.mfa_token,code});
  }
  if (r.ok){ S.access=r.body.access_token; S.refresh=r.body.refresh_token; S.role=r.body.role; S.username=user; applyRole(); }
  return r;
}
['u','p','totp'].forEach(id=>$(id).addEventListener('keydown',e=>{ if(e.key==='Enter') $('loginBtn').click(); }));
$('pwToggle').onclick=()=>{ const i=$('p'), show=i.type==='password'; i.type=show?'text':'password'; $('pwToggle').textContent=show?'Hide':'Show'; };
function setHH(){ document.documentElement.style.setProperty('--hh',document.querySelector('header').offsetHeight+'px'); }
window.addEventListener('resize',setHH);
$('toHolderTab').onclick=e=>{ e.preventDefault(); showTab('holder'); $('hu').focus(); };
$('loginBtn').onclick = async()=>{
  hideMsg('loginMsg');
  const user=$('u').value.trim();
  const r = await doLogin(user,$('p').value);
  if (r.otp){ showOtpBox(r); return; }
  if (r.needCode){ setMsg('loginMsg','info',r.body.detail); return; }
  if (r.ok){ $('totp').value=''; $('totpWrap').style.display='none'; $('p').value=''; hideMsg('loginMsg');
    showTab({admin:'admin',officer:'officer',holder:'holder'}[S.role]||'login'); }
  else setMsg('loginMsg','err', r.status===429?'Too many attempts. Wait a minute and retry.': r.status===401?'Wrong username, password or code.':errText(r.body));
};

// Show the code box right under the button that asked for it (Log in tab or a Holder card).
function placeOtp(after){ const a=$(after); if(a) a.after($('otpBox'),$('loginMsg')); }
function showOtpBox(r,after){
  placeOtp(after||'loginBtn');
  const single=!!r.single||!/email|@|\*\*\*/i.test(r.body.detail)&&!/ and /.test(r.body.detail);
  S.otpSingle=single; $('eotp').parentElement.style.display=single?'none':'';
  $('otpSent').textContent=r.body.detail;
  $('otpBox').style.display=''; $('eotp').value=$('potp').value=''; (single?$('potp'):$('eotp')).focus();
}
function otpDone(r){
  if(r.ok){ S.access=r.body.access_token; S.refresh=r.body.refresh_token; S.role=r.body.role; S.username=S.otp.user; S.otp=null;
    $('otpBox').style.display='none'; $('p').value=''; applyRole(); hideMsg('loginMsg'); showTab({admin:'admin',officer:'officer',holder:'holder'}[S.role]||'login'); }
  else setMsg('loginMsg','err',r.status===401?'That code is wrong or has expired.':errText(r.body));
}
$('otpBtn').onclick=async()=>{ hideMsg('loginMsg'); if(!S.otp) return;
  otpDone(await jsonPost('/api/v1/auth/mfa/verify',{mfa_token:S.otp.token,email_code:S.otpSingle?undefined:$('eotp').value.trim(),phone_code:$('potp').value.trim()})); };
$('otpResend').onclick=async()=>{ hideMsg('loginMsg'); if(!S.otp) return;
  const r=await jsonPost('/api/v1/auth/mfa/resend',{mfa_token:S.otp.token});
  if(r.ok){ S.otp.token=r.body.mfa_token; $('eotp').value=$('potp').value=''; setMsg('loginMsg','ok','New codes sent. The earlier ones no longer work. They last '+r.body.mfa_period_s+' seconds.'); }
  else setMsg('loginMsg','err',errText(r.body)); };
['eotp','potp'].forEach(id=>$(id).addEventListener('keydown',e=>{ if(e.key==='Enter') $('otpBtn').click(); }));

/* ---------- first-time set-up (only shown while no admin exists) ---------- */
(async()=>{ const r=await rawApi('/api/v1/auth/setup/status'); if(r.ok&&r.body&&r.body.setup_needed) $('setupCard').style.display=''; })();
$('setupBtn').onclick=async()=>{ hideMsg('setupMsg');
  const r=await jsonPost('/api/v1/auth/setup/first-admin',{setup_key:$('sk').value,username:$('su').value.trim(),password:$('sp').value,email:$('se').value.trim(),phone:$('sph').value.trim()});
  if(!r.ok){ setMsg('setupMsg','err',errText(r.body)); return; }
  $('sk').value=$('sp').value=''; const box=$('setupSecret'); clear(box); box.style.display='';
  addAll(box,h('div',{},h('b',{},'Admin created. Spare authenticator secret (shown once): '),h('span',{class:'mono'},r.body.totp_secret),copyBtn(r.body.totp_secret)),
    null);
  setMsg('setupMsg','ok','First admin "'+r.body.username+'" created.'); $('u').value=r.body.username; };

$('cpBtn').onclick=async()=>{ hideMsg('cpMsg');
  if($('cpn').value!==$('cpn2').value){ setMsg('cpMsg','err','The two new passwords are not the same.'); return; }
  const r=await jsonPost('/api/v1/me/password',{current_password:$('cpo').value,new_password:$('cpn').value});
  $('cpo').value=$('cpn').value=$('cpn2').value='';
  if(r.ok||r.status===204){ endSession(); showTab('login'); setMsg('loginMsg','ok','Password changed. Please log in with the new one.'); }
  else setMsg('cpMsg','err',r.status===401?'The current password is not right.':errText(r.body)); };

/* ---------- admin ---------- */
$('mkOfficer').onclick = async()=>{
  hideMsg('officerMsg'); const box=$('officerSecret'); box.style.display='none';
  const body={username:$('ou').value.trim(),password:$('op').value,role:$('orole').value};
  if(body.role==='admin'){ body.email=$('oe').value.trim(); body.phone=$('oph').value.trim();
    if(!body.email||!body.phone){ setMsg('officerMsg','err','An admin needs an email and a phone number: login codes are sent to both.'); return; } const pw=await askPassword('Create an admin account','Admins have full control. Type your own password to confirm.'); if(!pw) return; body.current_password=pw; }
  const r = await jsonPost('/api/v1/admin/users',body);
  if(!r.ok){ setMsg('officerMsg','err',errText(r.body)); return; }
  setMsg('officerMsg','ok',r.body.role+' "'+r.body.username+'" created.');
  loadUsers();
  clear(box); box.style.display='';
  box.append(h('div',{},h('b',{},'Authenticator secret (shown once): '),h('span',{class:'mono'},r.body.totp_secret),copyBtn(r.body.totp_secret)),
    h('div',{class:'hint'},'Add it to an authenticator app.'));
  $('op').value='';
};
const AUDIT_COLS=['seq','timestamp','action','actor','target'];
$('auditLoad').onclick = async()=>{
  hideMsg('auditMsg');
  const q=new URLSearchParams(); const a=$('af-action').value.trim(), b=$('af-actor').value.trim(), d=$('af-doc').value.trim();
  if(a)q.set('action',a); if(b)q.set('actor',b); if(d)q.set('doc_id',d); q.set('limit',$('af-limit').value||'25');
  const r=await api('/api/v1/admin/audit?'+q); if(!r.ok){ setMsg('auditMsg','err',errText(r.body)); return; }
  const rows=r.body.entries; const box=$('auditTable'); clear(box);
  if(!rows.length){ setMsg('auditMsg','info','No matching entries.'); return; }
  box.append(h('table',{},h('thead',{},h('tr',{},AUDIT_COLS.map(c=>h('th',{},c)))),
    h('tbody',{},rows.map(e=>h('tr',{},
      h('td',{},e.seq),h('td',{class:'mono'},e.timestamp),h('td',{},e.action),
      h('td',{},e.actor?(e.actor.username||e.actor.role||'-'):'-'),
      h('td',{class:'mono'},e.target?(e.target.doc_id||e.target.user_id||JSON.stringify(e.target)):'-'))))));
};
$('auditVerify').onclick = async()=>{
  hideMsg('auditMsg'); const r=await api('/api/v1/admin/audit/verify');
  if(!r.ok){ setMsg('auditMsg','err',errText(r.body)); return; }
  const b=r.body; setMsg('auditMsg', b.ok?'ok':'err', b.ok? ('Chain intact: '+b.entries+' entries, '+b.anchors_checked+' timestamp anchors checked.')
    : ('CHAIN BROKEN at entry '+b.first_broken_seq+': '+b.reason));
};
$('auditAnchor').onclick = async()=>{
  hideMsg('auditMsg'); const r=await jsonPost('/api/v1/admin/audit/anchor',{});
  if(!r.ok){ setMsg('auditMsg','err',errText(r.body)); return; }
  setMsg('auditMsg', r.body.anchored?'ok':'info', r.body.anchored?('Head anchored at entry '+r.body.seq+'.'):'Nothing new to anchor.');
};
$('auditExport').onclick = async()=>{
  const r=await api('/api/v1/admin/audit/export'); if(!r.ok){ setMsg('auditMsg','err',errText(r.body)); return; }
  const blob = typeof r.body==='string'? new Blob([r.body],{type:'application/x-ndjson'}) : r.body;
  saveBlob(blob,'audit.jsonl'); setMsg('auditMsg','ok','Downloaded audit.jsonl');
};
async function loadKeyList(){
  const r=await rawApi('/.well-known/gov-doc-keys'); const sel=$('kid'); clear(sel);
  if(!r.ok){ sel.append(h('option',{},'(could not load)')); return; }
  bundleKeys(r.body).forEach(k=>sel.append(h('option',{value:k.kid},k.kid+(k.revoked_at?'  [already revoked]':''))));
}
$('kconfirm').oninput = ()=>{ $('keyRevoke').disabled = $('kconfirm').value.trim()!=='REVOKE'; };
$('keyRevoke').onclick = async()=>{
  hideMsg('keyMsg'); const kid=$('kid').value; if(!kid) return;
  const pw=await askPassword('Revoke issuing key','The service stops issuing with this key straight away.'); if(!pw) return;
  const r=await jsonPost('/api/v1/admin/keys/'+encodeURIComponent(kid)+'/revoke',{current_password:pw});
  if(r.ok){ setMsg('keyMsg','ok','Key revoked at '+r.body.revoked_at+'. New issuance with it is now refused.'); $('kconfirm').value=''; $('keyRevoke').disabled=true; loadKeyList(); }
  else setMsg('keyMsg','err',errText(r.body));
};


/* ---------- admin: accounts ---------- */
function secretBox(box, title, secret, uri){
  clear(box); box.style.display='';
  box.append(h('div',{},h('b',{},title),h('span',{class:'mono'},secret),copyBtn(secret)),
    h('div',{class:'hint'},'Shown once. Add it to an authenticator app.'), h('div',{class:'hint mono'},uri||''));
}
async function loadUsers(){
  hideMsg('usersMsg'); const box=$('usersTable'); clear(box);
  const r=await api('/api/v1/admin/users?limit=200'); if(!r.ok){ setMsg('usersMsg','err',errText(r.body)); return; }
  const rows=r.body.users;
  box.append(h('table',{},h('thead',{},h('tr',{},['username','role','status','authenticator','actions'].map(c=>h('th',{},c)))),
    h('tbody',{},rows.map(u=>h('tr',{},
      h('td',{},u.username),h('td',{},u.role),
      h('td',{},h('span',{class:'pill '+(u.active?(u.locked?'warn':'ok'):'bad')},u.active?(u.locked?'locked out':'active'):'switched off')),
      h('td',{},h('span',{class:'pill '+(u.mfa_enrolled?'ok':'warn')},u.role==='admin'&&u.login_codes==='email+sms'?'email + SMS codes':u.mfa_enrolled?'authenticator':'not set up'),u.email?h('div',{class:'hint'},u.email+' · '+u.phone):null),
      h('td',{class:'row-actions'},
        u.role==='officer'&&u.active?h('button',{onclick:()=>showOfficerCode(u)},'Show login code'):null,
        h('button',{class:'sec',onclick:()=>userAction(u,'reset-mfa')},'Reset authenticator'),
        u.active?h('button',{class:'danger',onclick:()=>userAction(u,'deactivate')},'Switch off')
                :h('button',{class:'sec',onclick:()=>userAction(u,'reactivate')},'Switch on')))))));
}
async function userAction(u, action){
  hideMsg('usersMsg'); $('usersSecret').style.display='none';
  let r;
  if(action==='reactivate'){ r=await api('/api/v1/admin/users/'+encodeURIComponent(u.user_id)+'/'+action,{method:'POST'}); }
  else{ const pw=await askPassword((action==='reset-mfa'?'Reset the authenticator for ':'Switch off ')+u.username+'?'); if(!pw) return;
    r=await jsonPost('/api/v1/admin/users/'+encodeURIComponent(u.user_id)+'/'+action,{current_password:pw}); }
  if(!r.ok){ setMsg('usersMsg','err',errText(r.body)); return; }
  if(action==='reset-mfa'){ secretBox($('usersSecret'),'New authenticator secret for '+u.username+': ',r.body.totp_secret,r.body.totp_provisioning_uri); setMsg('usersMsg','ok','Authenticator reset. Their old sessions were ended.'); }
  else setMsg('usersMsg','ok',u.username+(action==='deactivate'?' switched off.':' switched on.'));
  loadUsers();
}
$('usersLoad').onclick=loadUsers;
$('orole').onchange=()=>{ $('contactFields').style.display=$('orole').value==='admin'?'':'none'; };
$('mkContacts').onclick=async()=>{ hideMsg('contactsMsg');
  const pw=await askPassword('Change my login contacts','Type your password to confirm.'); if(!pw) return;
  const r=await api('/api/v1/admin/me/contacts',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({current_password:pw,email:$('me').value.trim(),phone:$('mph').value.trim()})});
  if(r.ok) setMsg('contactsMsg','ok','Saved. From your next login, codes go to '+r.body.email+' and '+r.body.phone+'.'); else setMsg('contactsMsg','err',errText(r.body)); };
async function showOfficerCode(u){
  hideMsg('usersMsg'); const pw=await askPassword('Show the current login code for '+u.username+'?','Only admins can see this. It is recorded in the audit log.'); if(!pw) return;
  const r=await jsonPost('/api/v1/admin/users/'+encodeURIComponent(u.user_id)+'/officer-code',{current_password:pw});
  if(!r.ok){ setMsg('usersMsg','err',errText(r.body)); return; }
  const box=$('usersSecret'); clear(box); box.style.display='';
  const mins=Math.max(1,Math.ceil(r.body.valid_for_s/60));
  box.append(h('div',{},h('b',{},'Login code for '+u.username+': '),h('span',{class:'mono',style:'font-size:1.4rem'},r.body.code),copyBtn(r.body.code)),
    h('div',{class:'hint'},'Valid for about '+(r.body.valid_for_s>=120?mins+' more minutes':r.body.valid_for_s+' more seconds')+'.'));
}

/* ---------- admin: signing-key rotation ---------- */
async function loadSigningKeys(){
  const r=await api('/api/v1/admin/signing-keys'); const sel=$('skReq'); clear(sel);
  if(!r.ok){ $('sk-active').textContent='Could not load signing keys.'; return; }
  $('sk-active').textContent='Active key: '+(r.body.active_kid||'none')+'  |  keys in trust store: '+r.body.keys.length;
  if(!r.body.pending.length) sel.append(h('option',{value:''},'(no pending request)'));
  r.body.pending.forEach(p=>sel.append(h('option',{value:p.request_id},p.request_id.slice(0,8)+'  made '+p.created_at+' by '+p.requested_by)));
}
$('skNew').onclick=async()=>{
  hideMsg('skMsg'); $('skNew').disabled=true; setMsg('skMsg','info','Generating a 4096-bit key. This takes a few seconds.');
  const r=await api('/api/v1/admin/signing-keys/csr',{method:'POST'}); $('skNew').disabled=false;
  if(!r.ok){ setMsg('skMsg','err',errText(r.body)); return; }
  $('skCsr').value=r.body.csr_pem; $('skCsrBox').style.display='';
  setMsg('skMsg','ok','Request '+r.body.request_id.slice(0,8)+' created. Get the CSR signed offline, then paste the certificate.');
  await loadSigningKeys(); $('skReq').value=r.body.request_id;
};
$('skCsrDl').onclick=()=>saveBlob(new Blob([$('skCsr').value],{type:'application/x-pem-file'}),'request.csr.pem');
$('skAct').onclick=async()=>{
  hideMsg('skMsg'); const id=$('skReq').value; if(!id){ setMsg('skMsg','err','Pick a pending request first.'); return; }
  const pw=await askPassword('Activate the new signing key','This changes which key signs every new licence.'); if(!pw) return;
  const r=await jsonPost('/api/v1/admin/signing-keys/activate',{request_id:id,certificate_pem:$('skCert').value.trim(),current_password:pw});
  if(!r.ok){ setMsg('skMsg','err',errText(r.body)); return; }
  setMsg('skMsg','ok','New key active: '+r.body.kid+'. Older licences keep verifying.'); $('skCert').value=''; $('skCsrBox').style.display='none';
  loadSigningKeys(); loadKeyList();
};
$('skCancel').onclick=async()=>{
  hideMsg('skMsg'); const id=$('skReq').value; if(!id) return;
  const r=await api('/api/v1/admin/signing-keys/requests/'+encodeURIComponent(id),{method:'DELETE'});
  if(r.ok||r.status===204){ setMsg('skMsg','info','Request cancelled and its private key deleted.'); loadSigningKeys(); } else setMsg('skMsg','err',errText(r.body));
};

/* ---------- officer: new activation code ---------- */
$('reissueBtn').onclick=async()=>{
  hideMsg('lkMsg'); const box=$('reissueOut'); box.style.display='none';
  const r=await jsonPost('/api/v1/issuer/licences/'+encodeURIComponent($('lk').value.trim())+'/activation-code',{});
  if(!r.ok){ setMsg('lkMsg','err',errText(r.body)); return; }
  clear(box); box.style.display='';
  addAll(box,r.body.secret_key_sent_to?h('div',{},'A new secret key was texted to '+r.body.secret_key_sent_to+'. It is not shown here.'):
    h('div',{},h('b',{},'New activation code (shown once): '),h('span',{class:'mono'},r.body.activation_code),copyBtn(r.body.activation_code)),
    null);
};

/* ---------- officer ---------- */
['BLK','BLU','BRN','GRY','GRN','HAZ','MAR','PNK','DIC','UNK'].forEach(e=>$('eye').append(h('option',{},e)));
['CORRECTIVE_LENSES','HEARING_AID','AUTOMATIC_ONLY','DAYLIGHT_ONLY','PROSTHETIC','NONE_SPECIFIED']
  .forEach(c=>$('conds').append(h('label',{},h('input',{type:'checkbox',value:c}),c.replace(/_/g,' ').toLowerCase())));
const DOC_NAMES={DRIVERS_LICENCE:"Driver's licence",PASSPORT:'Passport',NATIONAL_ID:'National ID card',HEALTH_CARD:'Health card'};
const REVOKE_REASONS_H={LOST:'Reported lost',STOLEN:'Reported stolen',SUSPENDED:'Suspended by the authority',DATA_ERROR:'Issued with incorrect details',SUPERSEDED:'Replaced by a newer document'};
function syncDocFields(){ const t=$('dtype').value;
  document.querySelectorAll('#body-officer [data-for]').forEach(el=>{ el.style.display=el.dataset.for.split(' ').includes(t)?'':'none'; }); }
$('dtype').onchange=syncDocFields; syncDocFields();
let lastHolderId=null;
let camStream=null, camTimer=null, camBusy=false;
function useHolder(id){ $('hid').value=id||''; showTab('officer'); $('dtype').focus(); $('hid').scrollIntoView({behavior:'smooth',block:'center'}); toast('Holder id filled in. Choose the document type and issue.','ok'); }
let samplePhotoBlob=null;
function previewPhoto(blob){ const fr=new FileReader(); fr.onload=()=>{ const img=$('photoPrev'); img.src=fr.result; img.style.display=''; }; fr.readAsDataURL(blob); }
async function checkPhoto(blob){
  hideMsg('photoMsg'); if(S.role!=='officer') return;
  const fd=new FormData(); fd.append('photo',blob,'photo.jpg'); setMsg('photoMsg','info','Checking the photo...');
  const r=await api('/api/v1/issuer/photo-check',{method:'POST',body:fd});
  if(!r.ok){ setMsg('photoMsg','err',errText(r.body)); return; }
  if(r.body.ok) setMsg('photoMsg','ok','Photo accepted: one clear, front-facing face.');
  else setMsg('photoMsg','err','This photo cannot be used: '+(r.body.problems||[]).join(' '));
}
$('photo').onchange=()=>{ samplePhotoBlob=null; const f=$('photo').files[0]; if(f){ previewPhoto(f); checkPhoto(f); } };
$('samplePhoto').onclick=()=>{
  const c=h('canvas',{width:300,height:400}); const g=c.getContext('2d');
  g.fillStyle='#c8d2e1'; g.fillRect(0,0,300,400); g.fillStyle='#96786a'; g.beginPath(); g.ellipse(150,140,60,75,0,0,7); g.fill();
  g.fillStyle='#3c5078'; g.fillRect(60,230,180,170); g.fillStyle='#780000'; g.font='16px sans-serif'; g.fillText('SPECIMEN PHOTO',80,28);
  c.toBlob(b=>{ samplePhotoBlob=b; $('photo').value=''; previewPhoto(b); checkPhoto(b); },'image/jpeg',0.9);
};
function printSlip(b,data){
  document.querySelectorAll('.slip').forEach(x=>x.remove());
  document.body.append(h('div',{class:'slip'},h('h1',{},'Your '+(DOC_NAMES[b.doc_type]||'document').toLowerCase()+' is ready'),
    h('p',{},data.given_names+' '+data.family_name+' \u00b7 '+(b.document_number||'')),
    h('p',{},'To get it on your phone, open this website, choose Holder, and enter this one-time code:'),
    h('p',{style:'font:700 22pt ui-monospace,Menlo,monospace;letter-spacing:.1em'},b.activation_code),
    h('p',{},'Then choose your own username and password. The code works once. Keep this slip private and do not share the code.'),
    h('p',{style:'font-size:10pt'},'SPECIMEN / DEMO - not a real government service.')));
  window.print();
}
function addIssued(rec){ S.issued.unshift(rec); const sel=$('lkpick'); sel.insertBefore(h('option',{value:rec.doc_id},rec.licence_number+'  '+rec.name),sel.options[1]); }
$('lkpick').onchange=()=>{ if($('lkpick').value) $('lk').value=$('lkpick').value; };
/* Plain-language checks for the issuance form, so officers never see raw field keys or 422 text. */
function validateLicence(data){
  if(!data.family_name) return 'Please enter the family name.';
  if(!data.given_names) return 'Please enter the given names.';
  if(!/^\d{4}-\d{2}-\d{2}$/.test(data.date_of_birth||'')) return 'Please enter the date of birth as YYYY-MM-DD, for example 1998-04-12.';
  const dob=new Date(data.date_of_birth+'T00:00:00');
  if(isNaN(dob.getTime())) return 'That date of birth is not a real date. Please check it.';
  if(dob>new Date()) return 'The date of birth cannot be in the future.';
  if(!data.licence_classes||!data.licence_classes.length) return 'Please enter at least one licence class, for example G.';
  if(!data.sex) return 'Please choose the sex (F, M or X).';
  if(!data.height_cm||data.height_cm<50||data.height_cm>260) return 'Please enter the height in centimetres, between 50 and 260.';
  if(!data.eye_colour) return 'Please choose the eye colour.';
  const a=data.address||{};
  if(!a.street||!a.city||!a.region||!a.postal_code||!a.country) return 'Please fill in the full home address: street, city, region, postal code and country.';
  return null;
}
const FIELD_NAMES={family_name:'family name',given_names:'given names',date_of_birth:'date of birth',licence_classes:'licence classes',sex:'sex',height_cm:'height',eye_colour:'eye colour',conditions:'conditions',street:'street',city:'city',region:'region',postal_code:'postal code',country:'country',address:'home address',photo:'photo',holder_phone:'mobile number',issue_date:'issue date',expiry_date:'expiry date'};
function friendlyIssueError(body,status){
  if(status===503) return 'The timestamp service is unavailable, so nothing was issued. Please try again in a moment.';
  if(body&&body.code==='HOLDER_PHONE_REQUIRED') return "Please enter the holder's mobile number so they can get their sign-in codes, or enter an existing holder id.";
  // the server reports validation either as an "errors" list or as a single "field: message" string
  let pairs=[];
  if(body&&Array.isArray(body.errors))
    pairs=body.errors.map(e=>[(e.loc||[]).filter(x=>!/^(body|data)$/.test(x)&&!/^\d+$/.test(x)).pop(),String(e.msg||'')]);
  else if(body&&typeof body.detail==='string'&&body.detail.includes(':')&&!/validation failed/i.test(body.detail))
    pairs=body.detail.split(';').map(s=>{ const i=s.indexOf(':'); if(i<0) return ['',s.trim()];
      const head=s.slice(0,i).trim();
      // only a bare field path (no spaces) is a field name; free-form messages like
      // "unknown licence class(es): ZZ" are surfaced whole
      if(!/^[a-z_][\w.]*$/i.test(head)) return ['',s.trim()];
      return [head.split('.').filter(p=>!/^\d+$/.test(p)).pop(),s.slice(i+1).trim()]; });
  if(pairs.length){
    let [field,msg]=pairs[0]; msg=msg.replace(/^Value error,\s*/i,'');
    const nm=FIELD_NAMES[field]||'details entered';
    if(/^(issue_date|expiry_date|date_of_birth)$/.test(field)||/valid date|invalid character in year/i.test(msg))
      return 'Please enter the '+nm+' as YYYY-MM-DD, for example 1998-04-12.';
    if(/unicode letters|letters, spaces/i.test(msg)) return 'The '+nm+" can only contain letters, spaces, hyphens and apostrophes.";
    if(/field required/i.test(msg)) return 'Please fill in the '+nm+'.';
    // a clean human message (e.g. the Canadian postal-code / province rules) is shown as-is
    if(msg && !/input should|ensure this|string_type|type_error|value_error\.|not a valid/i.test(msg))
      return msg.charAt(0).toUpperCase()+msg.slice(1).replace(/\.?$/,'.');
    return 'Please check the '+nm+' and try again.';
  }
  if(body&&typeof body.detail==='string'){ const d=body.detail.replace(/^Value error,\s*/i,'');
    if(d && !/validation failed/i.test(d)) return d.charAt(0).toUpperCase()+d.slice(1).replace(/\.?$/,'.'); }
  return errText(body);
}
$('issueBtn').onclick = async()=>{
  hideMsg('issueMsg'); clear($('issueOut'));
  const f=samplePhotoBlob||$('photo').files[0]; if(!f){ setMsg('issueMsg','err','Please choose a photo, or click "Sample photo".'); return; }
  const t=$('dtype').value;
  const data={family_name:$('fn').value.trim(),given_names:$('gn').value.trim(),date_of_birth:$('dob').value.trim()};
  const addr=()=>({street:$('st').value.trim(),city:$('city').value.trim(),region:$('reg').value.trim(),postal_code:$('pc').value.trim(),country:$('cc').value.trim().toUpperCase()});
  if($('sex').value) data.sex=$('sex').value;
  if(t==='DRIVERS_LICENCE'){ data.licence_classes=$('cls').value.split(',').map(s=>s.trim()).filter(Boolean); data.address=addr();
    data.eye_colour=$('eye').value; data.height_cm=parseInt($('hgt').value,10);
    const conds=[...$('conds').querySelectorAll('input:checked')].map(i=>i.value); if(conds.length) data.conditions=conds;
    const verr=validateLicence(data); if(verr){ setMsg('issueMsg','err',verr); return; } }
  if($('issd').value.trim()) data.issue_date=$('issd').value.trim(); if($('expd').value.trim()) data.expiry_date=$('expd').value.trim();
  if($('hid').value.trim()) data.holder_id=$('hid').value.trim();
  if($('hphone').value.trim()) data.holder_phone=$('hphone').value.trim();
  if(!data.holder_id && !data.holder_phone){ setMsg('issueMsg','err',"Please enter the holder's mobile number (with country code, e.g. +14165550123) so they can get their sign-in codes. It isn't needed if you fill in an existing holder id."); return; }
  const fd=new FormData(); fd.append('doc_type',t); fd.append('data',JSON.stringify(data)); fd.append('photo',f,'photo.jpg');
  $('issueBtn').disabled=true; setMsg('issueMsg','info','Signing and timestamping...');
  const r=await api('/api/v1/issuer/documents',{method:'POST',body:fd}); $('issueBtn').disabled=false;
  if(!r.ok){ setMsg('issueMsg','err',friendlyIssueError(r.body,r.status)); return; }
  const b=r.body; lastHolderId=b.holder_id; setMsg('issueMsg','ok',(DOC_NAMES[b.doc_type]||'Document')+' issued.');
  addIssued({doc_id:b.doc_id,licence_number:b.licence_number,name:data.given_names+' '+data.family_name});
  $('lk').value=b.doc_id;
  addAll($('issueOut'),b.secret_key_sent_to?h('div',{class:'msg ok',style:'display:block'},'The holder\'s secret key was texted to '+b.secret_key_sent_to+'. It is not shown here.'):
    b.activation_code?h('div',{class:'secret'},
    h('div',{},h('b',{},'Activation code (give to the holder, shown once): '),h('span',{class:'mono'},b.activation_code),copyBtn(b.activation_code)),
    null):
    h('div',{class:'hint'},'Added to the holder\'s existing account.'),
    b.activation_code?h('button',{class:'sec',onclick:()=>printSlip(b,data)},'Print handover slip'):null,
    h('button',{class:'sec',onclick:()=>useHolder(b.holder_id)},'Issue another document for this holder'),
    kvNice({doc_id:b.doc_id,doc_type:b.doc_type,document_number:b.document_number,holder_id:b.holder_id,status:b.status,timestamp_authority:b.timestamp_authority,timestamped_at:b.timestamped_at,key_id:b.kid,qr_version:b.qr_version}));
};
async function lookup(){
  hideMsg('lkMsg'); clear($('lkOut')); $('revokeBox').style.display='none';
  const id=$('lk').value.trim(); if(!id) return;
  const r=await api('/api/v1/issuer/licences/'+encodeURIComponent(id)); if(!r.ok){ setMsg('lkMsg','err',errText(r.body)); return; }
  lastHolderId=r.body.holder_id; $('lkOut').append(kvNice(r.body)); $('revokeBox').style.display = r.body.status==='REVOKED'?'none':'';
}
$('lkBtn').onclick=lookup;
$('attachBtn').onclick=()=>useHolder(lastHolderId);
$('revokeBtn').onclick=async()=>{
  const b=$('revokeBtn');
  if(b.dataset.armed!=='1'){ b.dataset.armed='1'; b.textContent='Click again to confirm revoking'; setTimeout(()=>{b.dataset.armed='0';b.textContent='Revoke this licence'},4000); return; }
  b.dataset.armed='0'; b.textContent='Revoke this licence';
  const r=await jsonPost('/api/v1/issuer/licences/'+encodeURIComponent($('lk').value.trim())+'/revoke',{reason:$('rreason').value});
  if(r.ok){ setMsg('lkMsg','ok',r.body.already?'Already revoked.':'Revoked. The signed revocation list was updated; verifying the PDF now shows REVOKED.'); lookup(); }
  else setMsg('lkMsg','err',errText(r.body));
};

/* ---------- holder ---------- */
let actChallenge=null, acctExists=false;
function setActMode(exists){
  acctExists=exists; actChallenge=null; $('hotpWrap').style.display='none'; $('hotp').value='';
  $('acWrap').style.display=''; $('hpLabel').textContent=exists?'Your password':'Choose a password';
  $('hp').autocomplete=exists?'current-password':'new-password';
  $('activateBtn').textContent=exists?'Log in':'Activate and log in';
}
$('hu').addEventListener('change',async()=>{
  const name=$('hu').value.trim(); hideMsg('actHint'); if(name.length<3) return;
  const r=await jsonPost('/api/v1/auth/username-status',{username:name});
  if(!r.ok) return; setActMode(!!r.body.exists);
  if(r.body.exists) setMsg('actHint','info','You already have an account with this username. Type your secret key and password, then press Log in.');
  else setMsg('actHint','info','No account with this username yet. Activate it with your secret key.');
});
$('activateBtn').onclick=async()=>{
  hideMsg('activateMsg'); const user=$('hu').value.trim();
  if(acctExists){ const l=await doLogin(user,$('hp').value,undefined,$('ac').value.trim());
    if(l.otp||l.ok) $('ac').value='';
    if(l.otp){ showOtpBox(l,'activateBtn'); return; }
    if(l.ok&&S.role){ setMsg('activateMsg','ok','Signed in.'); loadMyDocs(); return; }
    setMsg('activateMsg','err',errText(l.body)); return; }
  const body={activation_code:$('ac').value.trim(),username:user,password:$('hp').value};
  if(!actChallenge){
    const st=await jsonPost('/api/v1/auth/holder/activate/start',{activation_code:body.activation_code});
    if(!st.ok){ setMsg('activateMsg','err',errText(st.body)); return; }
    if(st.body.otp_required){ actChallenge=st.body.challenge_id; $('hotpWrap').style.display=''; $('hotp').focus();
      $('activateBtn').textContent='Confirm and activate';
      setMsg('activateMsg','info','A code was sent to '+st.body.sent_to.phone+'. Type it above, then press the button again.'); return; }
  } else { body.challenge_id=actChallenge; body.otp=$('hotp').value.trim(); }
  const r=await jsonPost('/api/v1/auth/holder/activate',body);
  if(!r.ok){ setMsg('activateMsg','err',r.status===401&&actChallenge?'That phone code is wrong or expired. Press the button again after re-entering, or reload to get a new one.':errText(r.body)); return; }
  actChallenge=null; setActMode(true);
  const l=await doLogin(user,$('hp').value);
  if(l.otp){ showOtpBox(l,'activateBtn'); setMsg('loginMsg','ok','Account created. Enter the new phone code to log in.'); return; }
  setMsg('activateMsg','ok','Account created'+(l.ok?' and logged in.':'. Log in on the Log in tab.')); if(l.ok) loadMyDocs();
};
$('docLoginBtn').onclick=async()=>{
  hideMsg('docLoginMsg');
  const r=await jsonPost('/api/v1/auth/holder/doc-login/start',{document_number:$('dn').value.trim(),secret_key:$('dsk').value.trim()});
  if(!r.ok){ setMsg('docLoginMsg','err',r.status===401?'Those details do not match an account.':errText(r.body)); return; }
  $('dsk').value=''; S.otp={token:r.body.mfa_token,user:'holder'};
  showOtpBox({single:true,period:r.body.mfa_period_s,body:{detail:'A code was sent to '+r.body.sent_to.phone+'.'}},'docLoginBtn');
};
async function loadMyDocs(){
  hideMsg('holderMsg'); const box=$('myDocs'); clear(box); box.append(h('div',{class:'skel','aria-hidden':'true'}));
  const r=await api('/api/v1/holder/documents'); clear(box); if(!r.ok){ setMsg('holderMsg','err',errText(r.body)); return; }
  if(!r.body.documents.length){ box.append(emptyState('No documents yet','When an office issues a document to you, it will appear here.')); return; }
  for(const d of r.body.documents){
    const img=h('img',{alt:'QR code for this document',width:132,height:132,class:'idqr',title:'Show larger'});
    img.addEventListener('click',()=>showBigQr(img.src));
    const ph=h('img',{alt:'Photo on the document',class:'idphoto',style:'display:none'});
    const initials=(d.holder_name||'?').split(/\s+/).filter(Boolean).map(x=>x[0]).slice(0,2).join('').toUpperCase();
    const phBox=h('div',{class:'idphotobox'},h('span',{class:'idinit','aria-hidden':'true'},initials),ph);
    const active=d.status==='ACTIVE';
    const card=h('article',{class:'idcard'+(active?'':' idcard-off')},
      h('div',{class:'idtop'},h('span',{class:'idbrand'},'Gov-Doc'),h('span',{class:'idtype'},DOC_NAMES[d.doc_type]||d.doc_type),
        h('span',{class:'idstatus '+(active?'on':'off')},active?'Active':d.status.charAt(0)+d.status.slice(1).toLowerCase())),
      h('div',{class:'idbody'},phBox,
        h('div',{class:'idinfo'},
          h('div',{class:'idname'},d.holder_name||'Document holder'),
          d.document_number?h('div',{class:'idnum'},d.document_number):null,
          h('dl',{class:'iddates'},h('dt',{},'Issued'),h('dd',{},fmtDate(d.issued_at)),h('dt',{},'Expires'),h('dd',{},fmtDate(d.expires_at)))),
        img),
      active?null:h('div',{class:'msg err',style:'display:block;margin:.2rem 1.2rem .9rem'},
        'This document has been revoked.'+(REVOKE_REASONS_H[d.revoke_reason]?' Reason: '+REVOKE_REASONS_H[d.revoke_reason]+'.':'')
        +' The PDF can no longer be downloaded or shared. Its QR code still shows "revoked" when scanned.'),
      h('div',{class:'idactions'}, active?[
        h('button',{onclick:()=>getPdf(d.doc_id,false)},'Download PDF'),
        h('button',{class:'sec',onclick:()=>shareDoc(d,img)},'Share'),
        h('button',{class:'sec',onclick:()=>getPdf(d.doc_id,true)},'Check it'),
        h('button',{class:'sec',onclick:()=>getQr(d.doc_id)},'Download QR'),
        h('details',{class:'idmore'},h('summary',{},'More'),
          h('div',{class:'idmenu'},
            h('button',{class:'sec',onclick:()=>showBigQr(img.src)},'Show QR large'),
            h('button',{class:'sec',onclick:()=>getQr(d.doc_id,'offline')},'Offline QR'),
            h('button',{class:'sec',onclick:()=>tamperTest(d.doc_id)},'Tamper test'),
            h('div',{class:'idid'},'ID '+d.doc_id)))
      ]:[
        h('button',{class:'sec',onclick:()=>getQr(d.doc_id)},'Download QR'),
        h('button',{class:'sec',onclick:()=>showBigQr(img.src)},'Show QR large')
      ]));
    box.append(card);
    api('/api/v1/holder/documents/'+encodeURIComponent(d.doc_id)+'/qr').then(q=>{ if(q.ok) img.src=URL.createObjectURL(q.body); });
    api('/api/v1/holder/documents/'+encodeURIComponent(d.doc_id)+'/photo').then(q=>{ if(q.ok){ ph.onload=()=>phBox.classList.add('loaded'); ph.src=URL.createObjectURL(q.body); ph.style.display=''; } });
  }
}
function showBigQr(src){
  if(!src) return;
  const ov=h('div',{style:'position:fixed;inset:0;background:#fff;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:.8rem;cursor:zoom-out'},
    h('img',{src,alt:'QR code',style:'width:min(92vh,92vw);height:min(92vh,92vw);image-rendering:pixelated'}),
    h('div',{class:'hint',style:'color:#333'},'Press Esc to close.'));
  const close=()=>{ ov.remove(); document.removeEventListener('keydown',esc); }; const esc=e=>{ if(e.key==='Escape') close(); };
  ov.onclick=close; document.addEventListener('keydown',esc); document.body.append(ov);
}
/* close any open document "More" menu when clicking outside it, or on Escape */
document.addEventListener('click',e=>{ document.querySelectorAll('details.idmore[open]').forEach(d=>{ if(!d.contains(e.target)) d.open=false; }); });
document.addEventListener('keydown',e=>{ if(e.key==='Escape') document.querySelectorAll('details.idmore[open]').forEach(d=>{ d.open=false; }); });
let _jsqr=null;
function needJsQR(){ if(window.jsQR) return Promise.resolve(); if(!_jsqr) _jsqr=new Promise((ok,no)=>{ const s=document.createElement('script'); s.src='/ui/jsqr.js'; s.onload=ok; s.onerror=()=>{ _jsqr=null; no(new Error('Could not load the QR reader.')); }; document.head.append(s); }); return _jsqr; }
function b64u(bytes){ let s=''; for(const b of bytes) s+=String.fromCharCode(b); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
async function decodeQrBlob(blob){
  await needJsQR();
  const bmp=await createImageBitmap(blob); const cv=document.createElement('canvas'); cv.width=bmp.width; cv.height=bmp.height;
  const cx=cv.getContext('2d',{willReadFrequently:true}); cx.drawImage(bmp,0,0); const im=cx.getImageData(0,0,cv.width,cv.height);
  return jsQR(im.data,im.width,im.height,{inversionAttempts:'dontInvert'});
}
async function tamperTest(id){
  hideMsg('holderMsg'); const q=await api('/api/v1/holder/documents/'+encodeURIComponent(id)+'/qr?kind=offline');
  if(!q.ok){ setMsg('holderMsg','err',errText(q.body)); return; }
  const code=await decodeQrBlob(q.body); if(!code||!code.binaryData){ setMsg('holderMsg','err','Could not read the QR.'); return; }
  const bytes=Uint8Array.from(code.binaryData); bytes[Math.floor(bytes.length/2)]^=0x01;   // flip a single bit in the middle
  const v=await jsonPost('/api/v1/verify/qr',{qr_base64:b64u(bytes)}); renderVerify(v); showTab('verify');
}
async function getQr(id,kind){
  const r=await api('/api/v1/holder/documents/'+encodeURIComponent(id)+'/qr'+(kind==='offline'?'?kind=offline':''));
  if(!r.ok){ setMsg('holderMsg','err',errText(r.body)); return; }
  saveBlob(r.body,'document-qr.png'); setMsg('holderMsg','ok',kind==='offline'?'Offline QR downloaded. It holds the whole signed credential, so it is dense.':'QR image downloaded. Scan it with a phone to open the verification page, or upload it on the Verify tab.');
}
async function getPdf(id,check){
  hideMsg('holderMsg'); const r=await api('/api/v1/holder/documents/'+id+'/pdf');
  if(!r.ok){ setMsg('holderMsg','err',errText(r.body)); return; }
  if(check){ const fd=new FormData(); fd.append('file',r.body,'licence.pdf'); const v=await api('/api/v1/verify/pdf',{method:'POST',body:fd}); renderVerify(v); showTab('verify'); return; }
  saveBlob(r.body,'licence-'+id+'.pdf'); setMsg('holderMsg','ok','PDF downloaded. You can drop it on the Verify tab.');
}

/* ---------- verify ---------- */
const CHECK_INFO={format:'The file is readable and complete',algorithm:'Only the approved signature type is accepted',
  issuer:'The signing key chains to the trusted root',signature:'The data has not been changed since signing',
  timestamp:'An independent time stamp proves when it was signed',schema:'Every field is in the expected form',
  validity_period:'Today is within the issue and expiry dates',photo:'The photo matches the signed fingerprint',
  revocation:'The licence is not on the revoked list',pdf_signature:'The PDF file itself is signed and unchanged'};
const ORDER=Object.keys(CHECK_INFO);
const STATE_LABEL={pass:'PASS',warn:'WARNING',fail:'FAIL',skipped:'SKIPPED',not_run:'NOT RUN'};
async function shareDoc(d,img){
  // Share the signed licence PDF itself through the device's share sheet (Web Share API with a file).
  // The PDF holds personal data, so it is only sent where the holder picks a target in that sheet,
  // and it is never uploaded anywhere by this page. If file sharing is not supported, the PDF is downloaded instead.
  hideMsg('holderMsg');
  const r=await api('/api/v1/holder/documents/'+encodeURIComponent(d.doc_id)+'/pdf');
  if(!r.ok){ setMsg('holderMsg','err',errText(r.body)); return; }
  const safe=String(d.document_number||d.doc_id).replace(/[^A-Za-z0-9_-]/g,'');
  const name='licence-'+safe+'.pdf';
  const title=DOC_NAMES[d.doc_type]||'Document';
  let file=null; try{ file=new File([r.body],name,{type:'application/pdf'}); }catch(e){}
  if(file && navigator.share && navigator.canShare && navigator.canShare({files:[file]})){
    try{
      await navigator.share({files:[file],title:title,text:title+' (digitally signed PDF). It contains personal details, so only share it with people you trust.'});
      setMsg('holderMsg','ok','PDF shared. The person you sent it to can check it on the Verify tab.');
      return;
    }catch(e){
      if(e&&e.name==='AbortError') return;   // the holder closed the share sheet
    }
  }
  saveBlob(r.body,name);
  setMsg('holderMsg','ok','This browser cannot share files directly, so the PDF was downloaded instead. Attach it to a message to share it. It contains personal details, so only send it to people you trust.');
}
const INTEG_ICON={ok:'✔',changed:'✘',note:'ℹ'};
function integritySection(list){
  const bad=list.filter(i=>i.status==='changed');
  const ul=h('ul',{class:'checklist'});
  list.forEach(i=>{ const st=i.status==='changed'?'fail':i.status==='ok'?'pass':'note';
    const body=h('span',{},h('b',{},i.title),h('div',{class:'ckd'},i.detail));
    (i.changes||[]).forEach(c=>body.append(h('div',{class:'ckd'},(c.field?c.field+': ':'')+'signed ',h('b',{},c.signed==null?'(nothing)':c.signed),', the page shows ',h('b',{style:'color:var(--bad)'},c.page_shows==null?'(removed)':c.page_shows))));
    ul.append(h('li',{class:'ck ck-'+st},h('span',{class:'ckic','aria-hidden':'true'},st==='pass'?'\u2713':st==='fail'?'\u2715':'i'),body,h('span',{class:'ckst'},st==='fail'?'CHANGED':st==='pass'?'OK':''))); });
  const d=h('details',{class:'vchecks'},h('summary',{},bad.length?'What was changed in this PDF':'PDF file checks',h('span',{class:'pill '+(bad.length?'bad':'ok')},bad.length?bad.length+' changed':'All OK')),ul);
  if(bad.length) d.open=true;
  return d;
}
function consentBox(b){
  const did=b.document&&b.document.doc_id; const box=h('div',{class:'msg info',style:'display:block;margin-top:.8rem'});
  const out=h('div',{}); const msg=h('div',{class:'msg'});
  const ask=h('button',{class:'sec'},'Ask the holder for permission to see full details');
  const code=h('input',{placeholder:'6-digit code from the holder',inputmode:'numeric',maxlength:'6',style:'display:none;max-width:14rem'});
  const go=h('button',{style:'display:none'},'Show full details'); let cid=null;
  ask.onclick=async()=>{ ask.disabled=true; const r=await jsonPost('/api/v1/issuer/consent/request',{doc_id:did}); ask.disabled=false;
    if(!r.ok){ setMsgEl(msg,'err',errText(r.body)); return; } cid=r.body.challenge_id;
    setMsgEl(msg,'ok','A code was sent to '+r.body.sent_to+'. Ask the holder to read it to you.'); code.style.display=''; go.style.display=''; };
  go.onclick=async()=>{ const r=await jsonPost('/api/v1/issuer/consent/confirm',{challenge_id:cid,code:code.value.trim()});
    if(!r.ok){ setMsgEl(msg,'err',errText(r.body)); return; } clear(out); const d=Object.assign({},r.body.document); delete d.photo;
    out.append(h('h3',{style:'margin:.6rem 0 .3rem;font-size:1rem'},'Full details (holder agreed)'),kvNice(d)); code.style.display=go.style.display=ask.style.display='none'; msg.style.display='none'; };
  addAll(box,h('div',{},'Only basic details are shown. Full details (date of birth, address, height, eye colour...) need the holder\'s permission.'),ask,code,go,msg,out);
  return box;
}
function setMsgEl(el,kind,text){ el.className='msg '+kind; el.textContent=text; el.style.display='block'; }
function badgeClass(res){ return res==='VALID'?'b-ok':res==='VALID_WITH_WARNINGS'?'b-warn':'b-bad'; }
const VERDICT={VALID:['ok','Genuine and unchanged','Issued by the authority and not altered since.'],
  VALID_WITH_WARNINGS:['warn','Genuine, with notes','The document is genuine. Please read the notes below.'],
  EXPIRED:['warn','Expired','Genuine, but past its expiry date.'],NOT_YET_VALID:['warn','Not valid yet','Genuine, but its start date has not arrived.'],
  REVOKED:['bad','Revoked','The authority has cancelled this document. Do not accept it.'],
  INVALID_SIGNATURE:['bad','Not genuine','The signature does not match. It was changed or forged.'],
  UNKNOWN_ISSUER:['bad','Unknown issuer','Not signed by a trusted issuing key.'],TIMESTAMP_INVALID:['bad','Time stamp problem','The time stamp could not be confirmed.'],
  PHOTO_MISMATCH:['bad','Photo was changed','The photo does not match what was signed.'],
  PDF_ALTERED:['bad','This PDF was altered','The file was changed after it was issued. Trust only the signed record below.'],
  MALFORMED:['bad','We can\'t verify this','We couldn\'t read a licence in this file. Please upload the original PDF from the Gov-Doc app.']};
function renderVerify(r){
  const box=$('vresult'); clear(box); const b=r.body;
  if(!r.ok||!b||!b.result){ box.append(h('div',{class:'msg err'},errText(b))); return; }
  const [cls,title,text]=VERDICT[b.result]||['bad',b.result.replace(/_/g,' '),''];
  const card=h('div',{class:'card vcard'});
  card.append(h('div',{class:'verdict '+cls,role:'status'},h('div',{class:'vic','aria-hidden':'true'},cls==='ok'?'\u2713':cls==='warn'?'!':'\u2715'),
    h('div',{},h('h2',{},title),h('p',{},b.message&&cls!=='ok'?b.message:text))));
  if(b.warnings&&b.warnings.length) card.append(h('div',{class:'msg info',style:'display:block'},b.warnings.map(w=>h('div',{},w.message||w.code||w))));
  if(b.document){
    const d=Object.assign({},b.document); const photo=d.photo; delete d.photo;
    card.append(h('h3',{class:'vh'},'Signed details'),
      h('div',{class:'vdoc'},photo?h('img',{src:photo,alt:'Signed photo',class:'vphoto'}):null,kvNice(d)));
  }
  if(b.disclosure==='basic'&&S.role==='officer'&&b.document) card.append(consentBox(b));
  if(b.integrity&&b.integrity.length) card.append(integritySection(b.integrity));
  if(b.derived) card.append(h('h3',{class:'vh'},'Age'),kvNice(b.derived));
  if(b.issuance) card.append(h('h3',{class:'vh'},'Issued by'),kvNice(b.issuance));
  const names=ORDER.concat(Object.keys(b.checks).filter(k=>!ORDER.includes(k)));
  const passed=names.filter(n=>b.checks[n]==='pass').length;
  card.append(h('details',{class:'vchecks'},h('summary',{},'Security checks',h('span',{class:'pill '+(passed===names.length?'ok':'warn')},passed+' of '+names.length+' passed')),
    h('ul',{class:'checklist'},names.map(n=>{ const st=b.checks[n]||'not_run';
      return h('li',{class:'ck ck-'+st},h('span',{class:'ckic','aria-hidden':'true'},st==='pass'?'\u2713':st==='fail'?'\u2715':st==='warn'?'!':'\u2013'),
        h('span',{},CHECK_INFO[n]||n),h('span',{class:'ckst'},STATE_LABEL[st]||st)); }))));
  card.append(h('details',{class:'vraw'},h('summary',{},'Raw response'),h('pre',{},JSON.stringify(Object.assign({},b,b.document?{document:Object.assign({},b.document,{photo:b.document.photo?'(image)':undefined})}:{}),null,2))));
  box.append(card); box.scrollIntoView({behavior:'smooth',block:'start'});
}
function qrBody(c){
  // A QR can hold a verification link (http...), the signed text (eyJ...), or the compact binary credential.
  const t=(c.data||'').trim();
  if(/^https?:\/\//i.test(t) || (t.startsWith('eyJ')&&t.split('.').length===3)) return {jws:t};
  return {qr_base64:b64u(Uint8Array.from(c.binaryData))};
}
async function decodeImageFile(file){
  await needJsQR();
  // Read the QR in the browser (several sizes), so photos and screenshots work even if the server has no QR library.
  const bmp=await createImageBitmap(file);
  for(const sc of [1,0.5,2,0.35,1.5]){
    const w=Math.round(bmp.width*sc), hgt=Math.round(bmp.height*sc); if(w<80||hgt<80||w*hgt>36e6) continue;
    const cv=document.createElement('canvas'); cv.width=w; cv.height=hgt; const cx=cv.getContext('2d',{willReadFrequently:true});
    cx.fillStyle='#fff'; cx.fillRect(0,0,w,hgt); cx.drawImage(bmp,0,0,w,hgt);
    const im=cx.getImageData(0,0,w,hgt); const c=jsQR(im.data,w,hgt,{inversionAttempts:'attemptBoth'});
    if(c&&c.binaryData&&c.binaryData.length>20) return c;
  }
  return null;
}
async function vfile(inputId){
  // Works whichever box the file went into: a PDF is checked as a PDF, an image is read as a QR picture.
  const f=$(inputId).files[0]; if(!f){ $('vresult').replaceChildren(h('div',{class:'msg err'},'Choose a file first.')); return; }
  const head=new Uint8Array(await f.slice(0,8).arrayBuffer()); const isPdf=String.fromCharCode(...head.slice(0,5))==='%PDF-';
  if(isPdf){ const fd=new FormData(); fd.append('file',f); renderVerify(await api('/api/v1/verify/pdf',{method:'POST',body:fd})); return; }
  // Send the picture to the server so it can read the code AND check its appearance (e.g. a recoloured QR).
  // Fall back to reading it in the browser only if the server cannot decode the image (some photos/screenshots).
  const fd=new FormData(); fd.append('image',f);
  let v=await api('/api/v1/verify/qr',{method:'POST',body:fd});
  if(!v.ok || (v.body&&v.body.result==='MALFORMED')){
    try{ const c=await decodeImageFile(f); if(c){ v=await jsonPost('/api/v1/verify/qr',qrBody(c)); } }catch(e){ /* leave the server's result */ }
  }
  renderVerify(v);
}
$('vPdfBtn').onclick=()=>vfile('vpdf');
$('vQrBtn').onclick=()=>vfile('vqr');
function camStop(msg){
  if(camTimer){ clearInterval(camTimer); camTimer=null; }
  if(camStream){ camStream.getTracks().forEach(t=>t.stop()); camStream=null; }
  $('camvid').srcObject=null; $('camwrap').style.display='none'; $('camStop').style.display='none'; $('camStart').style.display='';
  if(msg!==undefined) $('camMsg').textContent=msg;
}
$('camStop').onclick=()=>camStop('Camera stopped.');
$('camStart').onclick=async()=>{
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){ $('camMsg').textContent='This browser blocks the camera here. Use http://localhost:8000 or HTTPS, or upload a QR image instead.'; return; }
  try{ await needJsQR(); }catch(e){ $('camMsg').textContent=e.message; return; }
  try{ camStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:1280}},audio:false}); }
  catch(e){ $('camMsg').textContent='Camera not available: '+(e.name==='NotAllowedError'?'permission was denied. Allow the camera for this site and try again.':e.name); return; }
  const v=$('camvid'); v.srcObject=camStream; await v.play(); $('camwrap').style.display=''; $('camStop').style.display=''; $('camStart').style.display='none';
  $('camMsg').textContent='Looking for a QR code...';
  const cv=$('camcv'), cx=cv.getContext('2d',{willReadFrequently:true});
  camTimer=setInterval(async()=>{
    if(camBusy||!v.videoWidth) return; camBusy=true;
    try{
      const sc=Math.min(1,1280/v.videoWidth); cv.width=Math.round(v.videoWidth*sc); cv.height=Math.round(v.videoHeight*sc);
      cx.drawImage(v,0,0,cv.width,cv.height); const im=cx.getImageData(0,0,cv.width,cv.height);
      const c=jsQR(im.data,im.width,im.height,{inversionAttempts:'dontInvert'});
      if(c&&c.binaryData&&c.binaryData.length>20){
        camStop('QR found. Checking...');
        const r=await jsonPost('/api/v1/verify/qr',qrBody(c));
        renderVerify(r); $('camMsg').textContent='Done. Scan another any time.';
      }
    } finally { camBusy=false; }
  },180);
};
window.addEventListener('pagehide',()=>camStop());
$('vJwsBtn').onclick=async()=>{
  const t=$('vjws').value.trim(); if(!t){ $('vresult').replaceChildren(h('div',{class:'msg err'},'Paste something first.')); return; }
  const body = /^eyJ[\w.-]+$/.test(t.replace(/\s+/g,'')) ? {jws:t.replace(/\s+/g,'')} : {qr_base64:t};
  renderVerify(await jsonPost('/api/v1/verify/qr',body));
};

/* ---------- signing-key bundle helper ---------- */
function bundleKeys(b){ return (b&&b.issuing_certificates&&b.issuing_certificates.jwks&&b.issuing_certificates.jwks.keys)||[]; }

/* ---------- boot ---------- */
applyRole(); showTab('login'); setHH(); $('u').focus();


/* ---------- automatic log-out after inactivity (staff 15 min, holders 30 min) ---------- */
(function(){
  let last=Date.now(), warned=false;
  const bump=()=>{ last=Date.now(); warned=false; };
  ['click','keydown','pointerdown','touchstart','scroll'].forEach(ev=>window.addEventListener(ev,bump,{passive:true}));
  setInterval(()=>{
    if(!S.role) return;
    const limit=(S.role==='holder'?30:15)*60000, idle=Date.now()-last;
    if(idle>limit){ const rt=S.refresh; if(rt) jsonPost('/api/v1/auth/logout',{refresh_token:rt}); endSession(); showTab('login'); setMsg('loginMsg','info','You were logged out because you were away for a while.'); }
    else if(idle>limit-60000 && !warned){ warned=true; toast('You will be logged out in 1 minute. Click anywhere to stay.','err'); }
  },10000);
})();
