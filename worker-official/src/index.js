import { officialFirebaseConfigReady, verifyOfficialFirebaseAdminIdentity } from './firebase-identity.js';
import { officialSessionSchemaReady, createOfficialSession, getOfficialSession, revokeOfficialSession, revokeOfficialUserSessions } from './auth-sessions.js';
import { officialCredentialSchemaReady, officialNativeKdfKnownAnswer, enrollOfficialAdminCredentialOnce, enrollOfficialCredential, verifyOfficialCredential, officialApplicantCredentialTag, validateOfficialApplicantPassword, officialApplicantKdfSelfTest } from './auth-credentials.js';
// 2027 CBMS Pangantucan HRMIS — OFFICIAL CANDIDATE GATEWAY, LOCKED BY DEFAULT.
// SECURITY NOTE: This is not approved for public applicant traffic. Do not set
// HRMIS_PORTAL_ENABLED=yes until production GAS authentication, database isolation,
// password storage, privacy controls, and role tests have been verified.
// Staging Basic auth is intentionally not used for a public applicant portal.
// Protect production GAS_WEB_APP_URL and HRMIS_SHARED_SECRET with Worker Secrets.

const ALLOWED = new Set(["addTraining", "dashboardStats", "deleteApplicationDocuments", "deleteExam", "deleteExamQuestion", "deleteJob", "downloadReportTemplateV29", "finalizeApplication", "forgotFinish", "forgotStart", "generateApplicantsTemplateDocxV29", "generateDocxReportV28", "generateTemplateDocxReportV29", "getApplicantPhotoBatch", "getApplicantProfile", "getApplication", "getDocument", "getExamAdmin", "getExamAttempt", "getFormConfig", "getHeaderProfile", "getPdfBrandAssets", "getPersonnelPhotoData", "getPhilippineTime", "getPublic", "getReportTemplateStatusV29", "getSettings", "importPersonnel", "listApplications", "listAttendance", "listEmployment", "listExamAdminData", "listHiredApplications", "listJobs", "listPeople", "listPersonnel", "listTrainings", "login", "logout", "markAttendance", "myApplications", "myExams", "promoteApplicant", "releaseExamResult", "reportExamMultiTab", "requestDocumentResubmission", "resendCode", "resetExamAttempt", "resetPassword", "saveExam", "saveExamQuestion", "saveJob", "savePersonnel", "saveReportTemplateV29", "saveSettings", "setApplicationStatus", "setExamStatus", "setJobStatus", "setPersonnelStatus", "startExam", "startRegistration", "submitApplication", "submitExam", "systemHealth", "updateApplicantProfile", "uploadDoc", "uploadResubmissionDoc", "verifyRegistration", "whoami"]);
const MAX_REQUEST_BYTES = 9 * 1024 * 1024;
const MAX_BACKEND_BYTES = 18 * 1024 * 1024;
const SENSITIVE_METHODS = new Set(['login','forgotStart','forgotFinish','resendCode','startRegistration','verifyRegistration']);
const PUBLIC_RPC = new Set(['systemHealth','getPhilippineTime','getPublic','login','logout','startRegistration','verifyRegistration','resendCode','forgotStart','forgotFinish']);
const json = (value, status=200) => new Response(JSON.stringify(value), {status, headers:{
  'content-type':'application/json; charset=utf-8',
  'cache-control':'no-store',
  'x-content-type-options':'nosniff',
  'referrer-policy':'no-referrer',
  'x-frame-options':'DENY'
}});
const portalEnabled = env => env.HRMIS_PORTAL_ENABLED === 'yes';
const backendReady = env => typeof env.GAS_WEB_APP_URL === 'string'
  && /^https:\/\/script\.google\.com\/macros\/s\/[^/]+\/exec(?:\?.*)?$/.test(env.GAS_WEB_APP_URL)
  && typeof env.HRMIS_SHARED_SECRET === 'string' && env.HRMIS_SHARED_SECRET.length >= 48;

async function readLimited(stream, maximum) {
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader(), chunks=[];
  let bytes=0;
  try {
    for (;;) {
      const {done,value}=await reader.read();
      if (done) break;
      bytes+=value.byteLength;
      if (bytes>maximum) {await reader.cancel().catch(()=>{}); return null;}
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const result=new Uint8Array(bytes);
  let offset=0;
  for (const item of chunks) {result.set(item,offset);offset+=item.byteLength;}
  return result;
}
function decodeUtf8(bytes){return new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
function encodeB64Url(buffer) {
  const bytes=new Uint8Array(buffer);
  let value='';
  for (const byte of bytes) value+=String.fromCharCode(byte);
  return btoa(value).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function sign(payload,secret) {
  const bytes=new TextEncoder(), key=await crypto.subtle.importKey(
    'raw',bytes.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return encodeB64Url(await crypto.subtle.sign('HMAC',key,bytes.encode(payload)));
}
async function rateLimited(request,env,method,args) {
  // These bindings are intentionally required (fail closed if missing).
  if (!env.RPC_LIMITER || !env.AUTH_IP_LIMITER || !env.AUTH_ACCOUNT_LIMITER) return 'missing';
  const ip=(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
  const general=await env.RPC_LIMITER.limit({key:'rpc:'+ip});
  if (!general.success) return 'limit';
  if (!SENSITIVE_METHODS.has(method)) return null;
  const perIp=await env.AUTH_IP_LIMITER.limit({key:'auth:'+ip});
  if (!perIp.success) return 'limit';
  let identifier='';
  if (typeof args[0]==='string') identifier=args[0].trim().toLowerCase().slice(0,200);
  if (identifier && identifier.includes('@')) {
    // No account identifier is sent to logs; bucket by digest in the limiter.
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(identifier));
    const key=method+':'+encodeB64Url(digest);
    const byAccount=await env.AUTH_ACCOUNT_LIMITER.limit({key});
    if (!byAccount.success) return 'limit';
  }
  return null;
}

// STEP 55: only known UI paths serve the existing single-page frontend.
// This is navigation, NOT an authorization mechanism: Admin/Applicant API checks stay in force.
const HRMIS_AUTH_ROUTES_ = new Set([
 '/auth/applicant','/auth/admin','/auth/applicant/register',
 '/auth/applicant/verify','/auth/applicant/forgot-password'
]);
const HRMIS_USER_ROUTES_ = Object.freeze({
 applicant:new Set(['','dashboard','profile','job-openings','create-application',
   'applications','exams','trainings']),
 admin:new Set(['','dashboard','applicants','exams','hired','employment',
   'jobs','application-setup','personnel','trainings'])
});
function hrmisAppRoute_(pathname){
 const path=String(pathname||'').replace(/\/+$/,'')||'/';
 if(HRMIS_AUTH_ROUTES_.has(path))return {kind:'auth'};
 const parts=path.split('/').filter(Boolean);
 if(parts.length>=1 && parts.length<=2 && HRMIS_USER_ROUTES_[parts[0]] &&
    HRMIS_USER_ROUTES_[parts[0]].has(parts[1]||''))return {kind:parts[0]};
 return null;
}
function hrmisSafeNext_(value){
 const next=String(value||'');
 if(next==='/'||next==='/index.html')return '/';
 return next.startsWith('/')&&hrmisAppRoute_(next)?next:'/';
}

function addHeaders(response) {
  const headers=new Headers(response.headers);
  headers.set('cache-control','no-store');
  headers.set('x-content-type-options','nosniff');
  headers.set('referrer-policy','no-referrer');
  headers.set('x-frame-options','DENY');
  headers.set('content-security-policy',"frame-ancestors 'none'");
  return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
}
async function prelaunch(request,env,url) {
  if (url.pathname !== '/' && url.pathname !== '/index.html')
    return json({ok:false,error:'Portal is not yet open'},404);
  if (request.method !== 'GET' && request.method !== 'HEAD')
    return json({ok:false,error:'Portal is not yet open'},405);
  // Show the existing institutional pre-launch page after entrance verification.
  // It never exposes registration, login, document uploads, or RPC.
  const splash=new URL('/prelaunch.html',url);
  const response=await env.ASSETS.fetch(new Request(splash, {method: 'GET'}));
  if (!response.ok) return new Response('Pre-launch page unavailable', {status:503});
  let html=await response.text();
  const testLink=env.HRMIS_TURNSTILE_FORM_TEST_ENABLED==='yes'
    ? `<p class="note"><strong>Security testing only:</strong> Entrance verification passed.
    You may also <a href="/__turnstile-test">test the Login and Registration human-verification widgets</a>.
    These forms do not log anyone in or collect applicant information.</p>`
    : `<p class="note">Human verification passed. The recruitment portal remains closed.</p>`;
  html=html.replace('</main>', testLink+'</main>');
  const headers={ 'content-type':'text/html; charset=utf-8', 'cache-control':'no-store',
    'x-content-type-options':'nosniff','referrer-policy':'no-referrer',
    'x-frame-options':'DENY', 'content-security-policy':"frame-ancestors 'none'"};
  return new Response(request.method==='HEAD'?null:html,{status:200,headers});
}


// --- Step 49: Turnstile double protection (locked candidate) ---
// These checks activate ONLY when HRMIS_PORTAL_ENABLED=yes.
// A visitor must pass the entry widget and receives a short-lived signed,
// HttpOnly browser cookie. Login, registration and password-reset requests
// additionally require a NEW Siteverify token for each submission.
const ENTRY_COOKIE_NAME = '__Host-cbms-entry';
const ENTRY_COOKIE_SECONDS = 3600;
const CAPTCHA_METHOD_ACTION = Object.freeze({
  login: 'login',
  startRegistration: 'register',
  forgotStart: 'forgot'
});
const REJECT_CAPTCHA = 'Human verification failed or expired. Please try again.';
function turnstileReady(env) {
  return /^[A-Za-z0-9_-]{10,128}$/.test(String(env.TURNSTILE_ENTRY_SITE_KEY || ''))
      && !String(env.TURNSTILE_ENTRY_SITE_KEY||'').startsWith('PUT_')
      && /^[A-Za-z0-9_-]{10,128}$/.test(String(env.TURNSTILE_FORM_SITE_KEY || ''))
      && !String(env.TURNSTILE_FORM_SITE_KEY||'').startsWith('PUT_')
      && String(env.TURNSTILE_ENTRY_SECRET || '').length >= 20
      && String(env.TURNSTILE_FORM_SECRET || '').length >= 20
      && String(env.TURNSTILE_COOKIE_SECRET || '').length >= 48;
}
function safeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
}
function entryPage(env, nextPath="/") {
  const gateDescription=portalEnabled(env)?"official HRMIS website":"official pre-launch page. Applicant registration and login remain closed";
  const buttonDescription=portalEnabled(env)?"Continue to HRMIS website":"Continue to pre-launch website";
  const key = safeHtml(env.TURNSTILE_ENTRY_SITE_KEY);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Human verification | 2027 CBMS Pangantucan HRMIS</title>
<link rel="icon" type="image/png" href="/pangantucan-icon.png">
<style>body{background:#edf6f7;color:#163e49;min-height:100vh;margin:0;display:grid;place-items:center;font:16px system-ui}
main{background:white;padding:clamp(18px,5vw,38px);border:1px solid #c7e0e3;max-width:450px;width:calc(100% - 48px);border-radius:16px;box-shadow:0 12px 42px #15394c14}
h1{font-size:23px;margin:0 0 10px}p{line-height:1.5;color:#455c66}button{background:#176475;color:white;border:0;border-radius:8px;padding:13px 24px;font-size:16px;cursor:pointer;width:100%;margin-top:20px}
small{display:block;color:#586f78;margin-top:16px}button:disabled{background:#839fa6;cursor:not-allowed}</style>
<script>
// These callbacks only control the visible button. The Worker still verifies
// the challenge token with Cloudflare on every submission.
let cbmsEntryReady=false, cbmsEntryReadyAt=0;
function cbmsEntrySet(ready,message){
  cbmsEntryReady=!!ready;
  const button=document.getElementById('cbms-entry-submit');
  const status=document.getElementById('cbms-entry-status');
  if(button)button.disabled=!ready;
  if(status)status.textContent=message;
}
function cbmsEntrySuccess(token){
  cbmsEntryReadyAt=Date.now();
  cbmsEntrySet(!!token, token?'Verification completed. You may continue.':'Waiting for a verification token.');
}
function cbmsEntryExpired(){cbmsEntryReadyAt=0;cbmsEntrySet(false,'Verification expired. Please complete the challenge again.');}
function cbmsEntryError(errorCode){
  cbmsEntryReadyAt=0;
  cbmsEntrySet(false,'Cloudflare verification could not complete (widget code '+String(errorCode||'unknown')+'). Refresh or check widget hostname.');
  return true;
}
function cbmsEntrySubmit(event){
  if(!cbmsEntryReady || Date.now()-cbmsEntryReadyAt>240000){
    event.preventDefault();
    cbmsEntryExpired();
    if(window.turnstile)window.turnstile.reset();
    return false;
  }
  const tokenInput=event.target.querySelector('input[name="cf-turnstile-response"]');
  if(!tokenInput || !tokenInput.value){
    event.preventDefault();
    cbmsEntrySet(false,'Verification token was not submitted. Please retry.');
    if(window.turnstile)window.turnstile.reset();
    return false;
  }
  cbmsEntrySet(false,'Validating your verification securely…');
  return true;
}
</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head>
<body><main><h1>2027 CBMS Pangantucan HRMIS</h1>
<p>For security, complete human verification before viewing the ${gateDescription}.</p>
<form method="POST" action="/__gate/verify" onsubmit="return cbmsEntrySubmit(event)">
<input type="hidden" name="next" value="${safeHtml(hrmisSafeNext_(nextPath))}">
<div class="cf-turnstile" data-sitekey="${key}" data-action="entry" data-appearance="always" data-theme="auto" data-callback="cbmsEntrySuccess" data-expired-callback="cbmsEntryExpired" data-timeout-callback="cbmsEntryExpired" data-error-callback="cbmsEntryError"></div>
<p id="cbms-entry-status" role="status" aria-live="polite">Complete the Cloudflare verification to continue.</p>
<button id="cbms-entry-submit" type="submit" disabled>${buttonDescription}</button></form>
<small>If the verification does not appear, enable JavaScript, check your connection, or contact the HRMIS support team.</small>
</main></body></html>`;
  return new Response(html, {status:200,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'same-origin','x-frame-options':'DENY'}});
}
async function siteVerify(token, secret, action, request) {
  const value=String(token||'');
  if(!value)return {ok:false,reason:'missing-token'};
  if(value.length>2048)return {ok:false,reason:'invalid-token'};
  // Cloudflare's documented minimal Siteverify JSON request.
  // The optional remoteip is deliberately omitted to eliminate one possible
  // malformed input while investigating a repeatable HTTP 400 response.
  // The secret and token must NEVER enter logs, HTML, or query strings.
  let r;
  try {
    r=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{
      method:'POST',
      headers:{'content-type':'application/json','accept':'application/json'},
      body:JSON.stringify({secret,response:value}),
      signal:AbortSignal.timeout(10000)
    });
  } catch(error) {
    const isTimeout=error && (error.name==='TimeoutError'||error.name==='AbortError');
    console.warn('[TURNSTILE] Siteverify transport:',isTimeout?'timeout':'network');
    return {ok:false,reason:isTimeout?'siteverify-timeout':'siteverify-network'};
  }
  // Read JSON even on HTTP 400: the earlier Worker dropped the actual reason
  // by returning before parsing Cloudflare's error response.
  const status=r.status;
  const type=(r.headers.get('content-type')||'').toLowerCase();
  const ray=(r.headers.get('cf-ray')||'').replace(/[^A-Za-z0-9-]/g,'').slice(0,50);
  let proof;
  try {
    proof=await r.json();
  } catch {
    // Log only bounded, non-sensitive metadata, never the response body.
    console.warn('[TURNSTILE] Siteverify non-JSON:',{status,type:type.slice(0,64),ray});
    return {ok:false,reason:r.ok?'siteverify-nonjson':'siteverify-http-nonjson',status};
  }
  if(!proof || typeof proof!=='object')
    return {ok:false,reason:r.ok?'siteverify-nonjson':'siteverify-http-nonjson',status};
  const codes=Array.isArray(proof['error-codes'])
    ? proof['error-codes'].filter(c=>typeof c==='string'&&/^[a-z-]{1,40}$/.test(c)).slice(0,5) : [];
  // Only Cloudflare-defined labels and response metadata are safe to log.
  if(!r.ok || proof.success!==true) {
    console.warn('[TURNSTILE] Siteverify response:',{status,codes,ray});
    if(codes.includes('invalid-input-secret')||codes.includes('missing-input-secret'))
      return {ok:false,reason:'secret-key-invalid'};
    if(codes.includes('timeout-or-duplicate'))return {ok:false,reason:'token-expired-or-reused'};
    if(codes.includes('invalid-input-response')||codes.includes('missing-input-response'))
      return {ok:false,reason:'invalid-token'};
    if(codes.includes('bad-request'))return {ok:false,reason:'bad-request'};
    if(codes.includes('internal-error'))return {ok:false,reason:'siteverify-internal'};
    if(!r.ok) {
      // Edge-generated JSON error pages can indicate a distinct infrastructure
      // problem. Only expose the numeric 1xxx Cloudflare error number.
      const title=String(proof.title||'');
      const edge=title.match(/\b(?:Error\s+)?(1\d{3})\b/i);
      if(edge)return {ok:false,reason:'siteverify-edge',edge:Number(edge[1])};
      return {ok:false,reason:'siteverify-http',status};
    }
    return {ok:false,reason:'verification-rejected'};
  }
  if(!r.ok)return {ok:false,reason:'siteverify-http',status};
  // Strict hostname + action binding. A token from another widget cannot pass.
  if(String(proof.hostname||'').toLowerCase()!==new URL(request.url).hostname.toLowerCase())
    return {ok:false,reason:'hostname-mismatch'};
  if(proof.action!==action)return {ok:false,reason:'action-mismatch'};
  return {ok:true,reason:'verified'};
}
const TURNSTILE_REASON_LABELS=Object.freeze({
  'missing-token':'TS01 — No verification token was received. Reload and complete the challenge.',
  'invalid-token':'TS02 — Token missing, malformed or rejected. Reload and retry with a fresh verification.',
  'secret-key-invalid':'TS03 — Secret Key was rejected. Check that this widget and Secret Key belong to the same Turnstile widget.',
  'hostname-mismatch':'TS04 — Token hostname does not match the official site. Check the widget hostname.',
  'action-mismatch':'TS05 — Token action does not match the form. Reload and retry.',
  'siteverify-network':'TS06-NET — Worker could not connect to Cloudflare Siteverify. Check Worker logs.',
  'siteverify-timeout':'TS06-TIMEOUT — Cloudflare Siteverify request timed out. Retry.',
  'siteverify-nonjson':'TS06-JSON — Unexpected successful response format from Siteverify.',
  'siteverify-internal':'TS06-INTERNAL — Siteverify reported an internal error. Retry.',
  'bad-request':'TS09-BAD-REQUEST — Siteverify reports malformed verification request. Check Worker logs.',
  'verification-rejected':'TS07 — Cloudflare did not approve the verification. Please retry.',
  'token-expired-or-reused':'TS08 — Token expired or already used. Reload and retry.'
});
function safeTurnstileReason(result){
  if(result?.reason==='siteverify-http' || result?.reason==='siteverify-http-nonjson'){
    const status=Number(result.status);
    const code=Number.isInteger(status)&&status>=100&&status<=599?status:'UNKNOWN';
    return 'TS06-HTTP-'+code+(result.reason==='siteverify-http-nonjson'?'-NONJSON':'')+' — Siteverify returned an HTTP error. Check Worker logs for Cloudflare Ray ID.';
  }
  if(result?.reason==='siteverify-edge'){
    const edge=Number(result.edge);
    return 'TS06-EDGE-'+(Number.isInteger(edge)&&edge>=1000&&edge<=1999?edge:'UNKNOWN')+' — Cloudflare edge rejected the Siteverify request. Check Worker logs.';
  }
  return TURNSTILE_REASON_LABELS[result?.reason]||TURNSTILE_REASON_LABELS['verification-rejected'];
}

function cookieValue(request, name) {
  const header=request.headers.get('cookie')||'';
  const field=header.split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='));
  return field ? field.slice(name.length+1) : '';
}
function fromB64url(value) {
  try {
    if(!/^[A-Za-z0-9_-]+$/.test(value)) return null;
    const b64=value.replace(/-/g,'+').replace(/_/g,'/');
    return Uint8Array.from(atob(b64.padEnd(Math.ceil(b64.length/4)*4,'=')), c=>c.charCodeAt(0));
  } catch{return null;}
}
async function cookieValid(request, env) {
  const cookie=cookieValue(request,ENTRY_COOKIE_NAME);
  const bits=cookie.split('.');
  if(bits.length!==3) return false;
  const [expires,nonce,mac]=bits;
  const until=Number(expires);
  if(!/^\d{13}$/.test(expires)|| !/^[0-9a-f-]{36}$/.test(nonce)||
     !Number.isSafeInteger(until) || until<Date.now() || until>Date.now()+ENTRY_COOKIE_SECONDS*1000) return false;
  const sig=fromB64url(mac);
  if(!sig || sig.length!==32) return false;
  const enc=new TextEncoder();
  const key=await crypto.subtle.importKey('raw',enc.encode(env.TURNSTILE_COOKIE_SECRET),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  return crypto.subtle.verify('HMAC',key,sig,enc.encode(expires+'.'+nonce));
}
async function onGateVerify(request,env) {
  if(request.method!=='POST') return json({ok:false,error:'Method not allowed'},405);
  const url=new URL(request.url);
  const origin=request.headers.get('origin');
  if(origin && origin!==url.origin) return json({ok:false,error:'Origin not permitted'},403);
  if((request.headers.get('sec-fetch-site')||'').toLowerCase()==='cross-site') return json({ok:false,error:'Origin not permitted'},403);
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/x-www-form-urlencoded'))
    return json({ok:false,error:'Invalid verification request'},415);
  if(Number(request.headers.get('content-length')||0)>4096) return json({ok:false,error:'Invalid verification request'},413);
  const body=await readLimited(request.body,4096);
  if(!body) return json({ok:false,error:'Invalid verification request'},413);
  const params=new URLSearchParams(decodeUtf8(body));
  const result=await siteVerify(params.get('cf-turnstile-response'),env.TURNSTILE_ENTRY_SECRET,'entry',request);
  if(!result.ok) return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Human verification unsuccessful</title><style>body{background:#edf6f7;color:#163e49;font:16px/1.5 system-ui;margin:0;padding:24px;display:grid;place-items:center;min-height:80vh}main{max-width:520px;background:white;padding:28px;border-radius:14px;border:1px solid #bdd6d9}a{color:#146478}</style><main><h1>Verification was not accepted</h1><p>${safeTurnstileReason(result)}</p><p><a href="/">Go back and retry verification</a></p><small>Applicant registration and login remain closed.</small></main></html>`,{status:403,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'same-origin','x-frame-options':'DENY'}});
  const until=String(Date.now()+ENTRY_COOKIE_SECONDS*1000);
  const message=until+'.'+crypto.randomUUID();
  const mac=await sign(message,env.TURNSTILE_COOKIE_SECRET);
  return new Response(null,{status:303,headers:{
    'location':hrmisSafeNext_(params.get('next')),'cache-control':'no-store',
    'set-cookie':ENTRY_COOKIE_NAME+'='+message+'.'+mac+'; Path=/; Max-Age='+ENTRY_COOKIE_SECONDS+'; Secure; HttpOnly; SameSite=Lax'
  }});
}
function entryRequired(request,env) {
  const url=new URL(request.url);
  if(request.method==='GET' && !url.pathname.startsWith('/api/')) return entryPage(env,url.pathname);
  return json({ok:false,error:'Human verification required. Reload the website.'},403);
}

// Locked-mode verification demo. These are *not* HRMIS login/registration.
// No credentials, applicant records, or Google Apps Script calls are accepted here.
function verificationTestPage(env, title, content, status=200) {
  const markup=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>${safeHtml(title)} | CBMS HRMIS</title>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  <style>body{margin:0;padding:20px;min-height:100vh;display:grid;place-items:center;background:#eef7f8;color:#173b51;font:16px/1.55 system-ui}main{box-sizing:border-box;max-width:760px;width:100%;background:#fff;border:1px solid #c8dce2;border-radius:16px;padding:clamp(22px,4vw,36px)}h1{font-size:25px}h2{font-size:19px}form{border:1px solid #e0e8ea;border-radius:12px;padding:18px;margin:16px 0}button{margin-top:12px;background:#146478;color:#fff;border:0;border-radius:7px;padding:11px 18px;cursor:pointer;font:inherit}a{color:#0d5b75}.note{background:#edf6f9;padding:12px;border-radius:7px}</style>
  </head><body><main>${content}</main></body></html>`;
  return new Response(markup,{status,headers:{'content-type':'text/html; charset=utf-8',
    'cache-control':'no-store','x-content-type-options':'nosniff',
    'referrer-policy':'same-origin','x-frame-options':'DENY',
    'content-security-policy':"frame-ancestors 'none'"}});
}
function demoPage(env) {
  const key=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  return verificationTestPage(env,'Turnstile testing',`<h1>Security test — Login & Registration</h1>
  <p class="note"><strong>This is not an active applicant portal.</strong> No passwords or applicant
  details will be requested, collected, or sent to Google Apps Script.</p>
  <form method="POST" action="/__turnstile-test/login"><h2>Login verification test</h2>
  <div class="cf-turnstile" data-sitekey="${key}" data-action="login" data-appearance="always"></div>
  <button type="submit">Test login verification</button></form>
  <form method="POST" action="/__turnstile-test/register"><h2>Registration verification test</h2>
  <div class="cf-turnstile" data-sitekey="${key}" data-action="register" data-appearance="always"></div>
  <button type="submit">Test registration verification</button></form>
  <p><a href="/">Return to official pre-launch page</a></p>`);
}
async function verifyDemoForm(request,env,url) {
  if(request.method!=='POST') return json({ok:false,error:'Method not allowed'},405);
  const action=url.pathname.slice('/__turnstile-test/'.length);
  if(action!=='login'&&action!=='register')return json({ok:false,error:'Not found'},404);
  const origin=request.headers.get('origin');
  if(origin&&origin!==url.origin)return json({ok:false,error:'Origin not permitted'},403);
  if((request.headers.get('sec-fetch-site')||'').toLowerCase()==='cross-site')
    return json({ok:false,error:'Origin not permitted'},403);
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/x-www-form-urlencoded'))
    return json({ok:false,error:'Form must be URL encoded'},415);
  if(Number(request.headers.get('content-length')||0)>4096)return json({ok:false,error:'Form too large'},413);
  let b;
  try {b=await readLimited(request.body,4096);}catch{return json({ok:false,error:'Invalid form'},400);}
  if(b===null)return json({ok:false,error:'Form too large'},413);
  let params;
  try {params=new URLSearchParams(decodeUtf8(b));}catch{return json({ok:false,error:'Invalid form'},400);}
  if([...params.keys()].some(k=>k!=='cf-turnstile-response'))
    return json({ok:false,error:'This is only a verification test; do not send personal details'},400);
  const valid=await siteVerify(params.get('cf-turnstile-response'),env.TURNSTILE_FORM_SECRET,action,request);
  if(!valid.ok)return verificationTestPage(env,'Verification failed',`<h1>Verification did not pass</h1>
    <p>${safeTurnstileReason(valid)}</p>
    <p><a href="/__turnstile-test">Back to test forms</a></p>`,403);
  return verificationTestPage(env,'Verification passed',`<h1>${action==='login'?'Login':'Registration'} human verification PASSED</h1>
    <p>Cloudflare confirmed a valid human-verification token for this action.</p>
    <p class="note">No HRMIS account was used. Applicant registration and login remain disabled.</p>
    <p><a href="/__turnstile-test">Test again</a> &nbsp; | &nbsp;
    <a href="/">Return to official pre-launch page</a></p>`);
}
function noPortalConfigPage(){
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>2027 CBMS Pangantucan — Pre-launch</title>
    <style>body{font:16px/1.6 system-ui;background:#eff7f8;color:#173b51;margin:0;min-height:100vh;display:grid;place-items:center;padding:20px}main{background:#fff;max-width:620px;padding:32px;border-radius:14px;border:1px solid #cfdee1}</style>
    <main><h1>2027 CBMS Pangantucan HRMIS</h1><p>The HRMIS portal is not yet open for applicants.</p>
    <p>Security verification is being configured. Registration and login remain disabled.</p></main></html>`,
    {status:200,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-frame-options':'DENY'}});
}


// OFFICIAL DEVELOPMENT: read-only signed bridge check while public HRMIS stays locked.
// Requires an already verified entrance cookie; never accepts applicants or credentials.
async function lockedBridgeCheck(request, env) {
  if (request.method !== 'GET') return json({ok:false,error:'Method not allowed'},405);
  if (!backendReady(env)) return json({ok:false,bridgeConnected:false,error:'Backend configuration incomplete'},503);
  if (!env.RPC_LIMITER) return json({ok:false,bridgeConnected:false,error:'Rate limiter unavailable'},503);
  const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
  try {
    const quota=await env.RPC_LIMITER.limit({key:'bridge-readonly:'+ip});
    if (!quota.success) return json({ok:false,error:'Too many requests; try later'},429);
    const payload=JSON.stringify({fn:'systemHealth',args:[],ts:Date.now(),nonce:crypto.randomUUID()});
    const signature=await sign(payload,env.HRMIS_SHARED_SECRET);
    const remote=await fetch(env.GAS_WEB_APP_URL,{
      method:'POST',redirect:'follow',headers:{'content-type':'text/plain; charset=utf-8'},
      body:JSON.stringify({payload,signature}),signal:AbortSignal.timeout(15000)
    });
    if (!remote.ok) return json({ok:false,bridgeConnected:false,error:'Backend HTTP check failed'},502);
    const responseBytes=await readLimited(remote.body,128*1024);
    if (responseBytes===null) return json({ok:false,bridgeConnected:false,error:'Unexpected backend response size'},502);
    const parsed=JSON.parse(decodeUtf8(responseBytes));
    const health=parsed && parsed.ok===true ? parsed.value : null;
    if (!health || health.ok!==true || health.databaseType!=='OFFICIAL' || health.schemaValid!==true)
      return json({ok:false,bridgeConnected:false,error:'Signed backend check did not pass'},502);
    // Refuse to call the bridge healthy if operational RPC is not still locked.
    if (health.operationalRpcEnabled!==false)
      return json({ok:false,bridgeConnected:true,backendLocked:false,error:'Backend lock is not enabled; review required'},409);
    const sessionStoreReady = await officialSessionSchemaReady(env);
    const credentialStoreReady = await officialCredentialSchemaReady(env);
    const nativeKdfReady = await officialNativeKdfKnownAnswer();
    return json({ok:true,bridgeConnected:true,database:'OFFICIAL',schemaValid:true,backendLocked:true,sessionStoreReady,credentialStoreReady,nativeKdfReady});
  } catch {
    return json({ok:false,bridgeConnected:false,error:'Secure bridge check unavailable'},502);
  }
}



// --- OFFICIAL Admin initial D1 credential enrollment (locked mode only) ---
// This is not Login. It NEVER creates an HRMIS session, does not open the
// applicant portal, and accepts no applicant registration. Enable temporarily
// only via HRMIS_ADMIN_ENROLLMENT_ENABLED=yes in Worker Variables.
const ADMIN_ENROLL_PATH = '/__official-admin-enroll';
function adminEnrollEnabled_(env) {
  return env.HRMIS_ADMIN_ENROLLMENT_ENABLED === 'yes'
    && env.HRMIS_PORTAL_ENABLED !== 'yes';
}
function adminEnrollPage_(env, heading, detail, status=200) {
  const title=safeHtml(heading);
  const message=safeHtml(detail);
  const key=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  const showForm=status===200;
  const form=showForm ? `<form method="POST" action="${ADMIN_ENROLL_PATH}" autocomplete="off">
    <label>One-time enrollment ticket (from OFFICIAL Apps Script Editor)
      <textarea name="ticket" rows="4" required maxlength="1500" spellcheck="false" autocomplete="off"></textarea></label>
    <label>New OFFICIAL Admin password (minimum 12 characters)
      <input name="password" type="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
    <label>Confirm new Admin password
      <input name="confirm" type="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
    <div class="cf-turnstile" data-sitekey="${key}" data-action="register" data-appearance="always"></div>
    <button type="submit">Enroll first Admin credential</button>
  </form>` : `<p><a href="/">Return to official pre-launch page</a></p>`;
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>${title} · 2027 CBMS Pangantucan HRMIS</title>
  ${showForm?'<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>':''}
  <style>body{background:#eaf4f5;color:#153e4c;font:16px/1.55 system-ui;margin:0;padding:20px;min-height:90vh;display:grid;place-items:center}
    main{box-sizing:border-box;width:min(100%,560px);background:#fff;padding:clamp(20px,5vw,40px);border:1px solid #c6dadd;border-radius:16px}
    h1{font-size:1.55rem;margin:0 0 12px}p{margin:10px 0 18px}label{display:block;font-weight:600;margin:12px 0}
    input,textarea{box-sizing:border-box;font:inherit;display:block;width:100%;border:1px solid #a9c3ca;border-radius:8px;padding:11px;margin:6px 0}
    button{font:inherit;color:#fff;background:#176478;border:0;border-radius:9px;padding:12px 16px;margin-top:14px;width:100%;cursor:pointer}
    small{color:#4b6470}a{color:#125c74}</style>
  </head><body><main><h1>${title}</h1><p>${message}</p>${form}
    <small>OFFICIAL DEVELOPMENT only. This does not open Login or Registration. Never share your ticket or password.</small>
  </main></body></html>`;
  return new Response(html,{status,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'referrer-policy':'same-origin','x-content-type-options':'nosniff','x-frame-options':'DENY',
    'content-security-policy':"frame-ancestors 'none'; base-uri 'none'"}});
}
async function verifyOfficialAdminTicket_(ticket,env) {
  // Ticket format: base64url(JSON).base64url(HMAC-SHA256).
  // Script editor is the ONLY issuer: no network endpoint issues tickets.
  try {
    if(typeof ticket!=='string' || ticket.length>1500 || ticket.length<80) return null;
    const segments=ticket.trim().split('.');
    if(segments.length!==2) return null;
    const [encoded,mac]=segments;
    if(encoded.length>1200) return null;
    const digest=fromB64url(mac);
    const payloadBytes=fromB64url(encoded);
    if(!digest || digest.length!==32 || !payloadBytes || payloadBytes.length>900) return null;
    const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.HRMIS_SHARED_SECRET),
      {name:'HMAC',hash:'SHA-256'},false,['verify']);
    if(!(await crypto.subtle.verify('HMAC',key,digest,
      new TextEncoder().encode('OFFICIAL_ADMIN_ENROLL_V1:'+encoded))))return null;
    const data=JSON.parse(decodeUtf8(payloadBytes));
    const now=Date.now();
    if(data?.v!==1 || data?.aud!=='pangantucan-official-admin-enrollment' ||
       data?.iss!=='official-gas-editor' || data?.role!=='Admin' ||
       typeof data.sub!=='string' || data.sub.length>254 ||
       !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.sub) ||
       data.sub!==data.sub.toLowerCase() ||
       !Number.isSafeInteger(data.iat) || !Number.isSafeInteger(data.exp) ||
       data.iat>now+30000 || data.iat<now-15*60*1000 ||
       data.exp<=now || data.exp>data.iat+15*60*1000 ||
       !/^[0-9a-f-]{36}$/i.test(String(data.nonce||'')))return null;
    return data.sub;
  } catch{return null;}
}
async function adminEnroll_(request,env,url){
  if(!adminEnrollEnabled_(env))return json({ok:false,error:'Not found'},404);
  if(request.method==='GET')return adminEnrollPage_(env,'OFFICIAL Admin credential enrollment',
    'Use a fresh one-time authorization ticket generated from the OFFICIAL Apps Script Editor. Set a new unique password for Cloudflare D1 authentication.');
  if(request.method!=='POST')return json({ok:false,error:'Method not allowed'},405);
  if(!backendReady(env) || !env.AUTH_DB || !env.AUTH_IP_LIMITER || !env.AUTH_ACCOUNT_LIMITER)
    return adminEnrollPage_(env,'Enrollment unavailable','Required OFFICIAL security configuration is unavailable.',503);
  if(typeof env.HRMIS_AUTH_PEPPER!=='string' || env.HRMIS_AUTH_PEPPER.length<48)
    return adminEnrollPage_(env,'Enrollment unavailable','The OFFICIAL password security secret is not configured.',503);
  // Browser privacy settings may omit Origin on a same-origin form POST.
  // Require affirmative same-origin evidence; do not allow cross-site or
  // same-site requests (including untrusted subdomains).
  const origin=request.headers.get('origin');
  const fetchSite=String(request.headers.get('sec-fetch-site')||'').toLowerCase();
  const referer=request.headers.get('referer');
  let sameOriginReferer=false;
  if(referer) {
    try { sameOriginReferer=new URL(referer).origin===url.origin; }
    catch { sameOriginReferer=false; }
  }
  const badOrigin=!!origin && origin!==url.origin;
  const badFetchSite=!!fetchSite && fetchSite!=='same-origin';
  const badReferer=!!referer && !sameOriginReferer;
  const noSameOriginProof=!origin && fetchSite!=='same-origin' && !sameOriginReferer;
  if(badOrigin || badFetchSite || badReferer || noSameOriginProof)
    return json({ok:false,error:'Origin not permitted'},403);
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/x-www-form-urlencoded'))
    return json({ok:false,error:'Invalid enrollment form'},415);
  if(Number(request.headers.get('content-length')||0)>6000) return json({ok:false,error:'Form too large'},413);
  const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
  // Diagnostic stage markers only: no request body, passwords, tokens or IPs are logged.
  let enrollmentStage = 'ip-rate-limit';
  try{
    const limited=await env.AUTH_IP_LIMITER.limit({key:'official-admin-first-enroll:'+ip});
    if(!limited.success)return adminEnrollPage_(env,'Too many attempts','Please contact the authorized administrator.',429);
    enrollmentStage = 'read-form-body';
    const raw=await readLimited(request.body,6000);
    if(!raw)return adminEnrollPage_(env,'Enrollment refused','Invalid enrollment request.',400);
    enrollmentStage = 'parse-form-body';
    const form=new URLSearchParams(decodeUtf8(raw));
    const keys=[...form.keys()];
    if(keys.some(x=>!['ticket','password','confirm','cf-turnstile-response'].includes(x)))
      return adminEnrollPage_(env,'Enrollment refused','Unexpected form fields.',400);
    enrollmentStage = 'turnstile-siteverify';
    const challenge=await siteVerify(form.get('cf-turnstile-response'),env.TURNSTILE_FORM_SECRET,'register',request);
    if(!challenge.ok)return adminEnrollPage_(env,'Verification failed','Please reload and complete human verification again.',403);
    enrollmentStage = 'verify-admin-ticket';
    const email=await verifyOfficialAdminTicket_(form.get('ticket'),env);
    if(!email)return adminEnrollPage_(env,'Enrollment refused','Invalid or expired authorization ticket.',403);
    enrollmentStage = 'account-hash';
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(email));
    const accountBucket='first-enroll:'+encodeB64Url(digest);
    enrollmentStage = 'account-rate-limit';
    const userLimited=await env.AUTH_ACCOUNT_LIMITER.limit({key:accountBucket});
    if(!userLimited.success)return adminEnrollPage_(env,'Too many attempts','Please contact the authorized administrator.',429);
    enrollmentStage = 'password-policy';
    const pw=form.get('password'),confirm=form.get('confirm');
    if(typeof pw!=='string' || pw!==confirm || pw.length<12 || pw.length>256)
      return adminEnrollPage_(env,'Enrollment refused','Passwords must match and contain at least 12 characters.',400);
    enrollmentStage = 'password-kdf-or-d1-write';
    const outcome=await enrollOfficialAdminCredentialOnce(env,email,pw);
    enrollmentStage = 'render-result';
    if(!outcome.created)return adminEnrollPage_(env,'Credential already enrolled',
      'An OFFICIAL Admin credential already exists. No password was changed. Do not try to enroll again.',409);
    return adminEnrollPage_(env,'OFFICIAL Admin credential enrolled',
      'The password verifier was stored in D1. No session was issued, and the portal remains locked. Disable HRMIS_ADMIN_ENROLLMENT_ENABLED now.',201);
  }catch(error){
    // Security-safe diagnostics: record ONLY a fixed stage label and a bounded
    // standard error type. Never log error.message, stack, form, tickets or secrets.
    const allowedTypes = new Set(['Error','TypeError','RangeError','OperationError',
      'DataError','NotSupportedError','QuotaExceededError','TimeoutError','AbortError']);
    const reportedType = String(error?.name || 'OtherError');
    console.error('[OFFICIAL_ADMIN_ENROLL_DIAGNOSTIC]', {
      stage: enrollmentStage,
      errorType: allowedTypes.has(reportedType) ? reportedType : 'OtherError',
      responseStatus: 503
    });
    return adminEnrollPage_(env,'Enrollment unavailable',
      'The OFFICIAL enrollment could not finish. No portal access was granted.',503);
  }
}
// OFFICIAL FIREBASE IDENTITY HANDSHAKE — LOCKED-ONLY AND NON-PRIVILEGED.
// Firebase passwords go directly from the browser to Firebase Authentication.
// Worker verifies only Google's signed ID token, expected project and allowlisted UID.
// Never issues a session, turns on RPC, or assigns HRMIS Admin role.
const FIREBASE_PROBE_PAGE = '/__official-firebase-check';
const FIREBASE_PROBE_API = '/__official-firebase-check/verify';
function firebaseProbeEnabled_(env) {
  return env.HRMIS_FIREBASE_IDENTITY_CHECK_ENABLED==='yes' &&
    !portalEnabled(env) && officialFirebaseConfigReady(env);
}
function firebaseProbePage_(env) {
  // Firebase Web API key is a public browser identifier, never a service-account key.
  const key=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
  if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(key))
    return json({ok:false,error:'Firebase web API key is not configured'},503);
  const formKey=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>Official Firebase identity check — HRMIS locked</title>
  <style>body{background:#eef6f8;color:#183a44;font:16px/1.5 system-ui;margin:0;min-height:100vh;display:grid;place-items:center;padding:16px}main{width:min(500px,100%);box-sizing:border-box;background:white;padding:28px;border-radius:14px;border:1px solid #b8d4dc}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0 18px;font:inherit}button{background:#155b69;border:0;color:white;border-radius:7px;cursor:pointer}button:disabled{background:#7b999c}p{line-height:1.55}small{color:#566a70}label{display:block}a{color:#155b69}</style>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  </head><body><main><h1>OFFICIAL Firebase identity check</h1>
  <p><strong>DEVELOPMENT ONLY.</strong> This only tests Firebase identity and the approved Admin UID. It cannot open the HRMIS portal or access records.</p>
  <form id="frm"><label>Firebase Admin email<input name="email" type="email" autocomplete="username" maxlength="254" required></label>
  <label>Firebase password<input name="password" type="password" autocomplete="current-password" required></label>
  <div class="cf-turnstile" data-sitekey="${formKey}" data-action="login" data-appearance="always"></div>
  <button id="submit" type="submit">Verify Firebase identity</button>
  </form>
  <button id="send-email" type="button" hidden disabled>Send Firebase verification email</button>
  <p id="status" aria-live="polite"></p>
  <small>Verification email is sent only to your signed-in Firebase Admin account. No HRMIS session will be issued. Never send passwords or tokens through chat.</small>
  <p><a href="/">Return to OFFICIAL pre-launch</a></p>
  <script>
  const API_KEY=${JSON.stringify(key)};
  const form=document.getElementById('frm'),status=document.getElementById('status'),button=document.getElementById('submit');
  const emailButton=document.getElementById('send-email');
  // Temporarily hold an approved ID token in browser memory only, never in storage or URLs.
  let approvedEmailToken=null,approvedTokenExpiresAt=0;
  function clearApprovedEmailToken(){
    approvedEmailToken=null;approvedTokenExpiresAt=0;
    emailButton.hidden=true;emailButton.disabled=true;
  }
  form.addEventListener('submit',async function(event){
    event.preventDefault();clearApprovedEmailToken();button.disabled=true;status.textContent='Checking securely…';
    const email=form.elements.email.value,password=form.elements.password.value;
    form.elements.password.value='';
    const captcha=form.querySelector('[name="cf-turnstile-response"]')?.value||'';
    if(!captcha){status.textContent='Complete the human verification first.';button.disabled=false;return;}
    try{
      const login=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(API_KEY),{
        method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify({email,password,returnSecureToken:true}),cache:'no-store'});
      // Never persist idToken or refreshToken in sessionStorage, localStorage or cookies.
      const loginResult=await login.json();
      if(!login.ok||typeof loginResult.idToken!=='string')throw Error('Firebase did not accept the credentials.');
      const check=await fetch('/__official-firebase-check/verify',{
        method:'POST',headers:{'content-type':'application/json'},credentials:'same-origin',cache:'no-store',
        body:JSON.stringify({idToken:loginResult.idToken,turnstileToken:captcha})});
      const result=await check.json();
      if(result.ok===true && result.identityVerified===true && result.adminRoleVerified===false && result.hrmisAccessGranted===false){
        status.textContent='Identity verified. Email verified: '+(result.emailVerified?'YES':'NO')+'. No HRMIS access granted.';
        // The Worker has verified this very token's signature, project and allowlisted UID.
        // Only expose a one-time email action for that verified, freshly signed-in identity.
        if(result.emailVerified===false && result.recentSignIn===true){
          approvedEmailToken=loginResult.idToken;
          approvedTokenExpiresAt=Date.now()+120000;
          emailButton.hidden=false;emailButton.disabled=false;
        }
      } else {
        status.textContent='Verification not approved. '+(result.error||'Please check the configuration.');
      }
    }catch(e){status.textContent='Check unsuccessful. '+(e instanceof Error?e.message:'Please retry.');}
    finally{if(window.turnstile)window.turnstile.reset();button.disabled=false;}
  });
  emailButton.addEventListener('click',async function(){
    const idToken=approvedEmailToken;
    const stillValid=!!idToken && Date.now()<=approvedTokenExpiresAt;
    // One click consumes the temporary token, even if Firebase declines the request.
    clearApprovedEmailToken();
    if(!stillValid){status.textContent='Verification expired. Complete the identity check again.';return;}
    status.textContent='Requesting a Firebase verification email…';
    try{
      // Firebase sends only to the email attached to this authenticated ID token.
      // The Worker never receives this email request and no HRMIS permissions change.
      const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key='+encodeURIComponent(API_KEY),{
        method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify({requestType:'VERIFY_EMAIL',idToken}),cache:'no-store'});
      if(!response.ok)throw Error('Firebase did not accept the verification email request.');
      status.textContent='Firebase accepted the email request. Check your Admin inbox and spam folder, open the verification link, then sign in again to recheck your email status. HRMIS remains closed.';
    }catch{
      status.textContent='Verification email could not be requested. Please sign in and verify identity again, or review Firebase email sending limits. HRMIS remains closed.';
    }
  });
  </script></main></body></html>`;
  return new Response(html,{status:200,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'same-origin',
    'content-security-policy':"default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://identitytoolkit.googleapis.com https://challenges.cloudflare.com; style-src 'unsafe-inline'; img-src 'self' data: https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}
async function firebaseProbe_(request,env,url) {
  if(!firebaseProbeEnabled_(env))return json({ok:false,error:'Not found'},404);
  if(url.pathname===FIREBASE_PROBE_PAGE)
    return request.method==='GET'?firebaseProbePage_(env):json({ok:false,error:'Method not allowed'},405);
  if(url.pathname!==FIREBASE_PROBE_API)return json({ok:false,error:'Not found'},404);
  if(request.method!=='POST')return json({ok:false,error:'Method not allowed'},405);
  if(request.headers.get('origin')!==url.origin ||
     request.headers.get('sec-fetch-site')!=='same-origin')
    return json({ok:false,error:'Origin not permitted'},403);
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON'},415);
  if(Number(request.headers.get('content-length')||0)>9000)return json({ok:false,error:'Request too large'},413);
  if(!env.AUTH_IP_LIMITER)return json({ok:false,error:'Security limit unavailable'},503);
  try {
    const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
    const limited=await env.AUTH_IP_LIMITER.limit({key:'firebase-identity-check:'+ip});
    if(!limited.success)return json({ok:false,error:'Too many attempts'},429);
    const bodyBytes=await readLimited(request.body,9000);
    if(!bodyBytes)return json({ok:false,error:'Invalid request'},400);
    const body=JSON.parse(decodeUtf8(bodyBytes));
    if(!body || Object.keys(body).some(k=>!['idToken','turnstileToken'].includes(k)))
      return json({ok:false,error:'Invalid request'},400);
    if(typeof body.idToken!=='string'||typeof body.turnstileToken!=='string')
      return json({ok:false,error:'Invalid request'},400);
    const captcha=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,'login',request);
    if(!captcha.ok)return json({ok:false,error:'Human verification rejected'},403);
    const identity=await verifyOfficialFirebaseAdminIdentity(body.idToken,env);
    if(!identity.ok)return json({ok:false,error:'Firebase identity not approved'},403);
    // Identity check only. No D1 session, GAS RPC, or HRMIS Admin role grant.
    return json({ok:true,identityVerified:true,emailVerified:identity.emailVerified,
      recentSignIn:identity.recentlySignedIn,adminRoleVerified:false,hrmisAccessGranted:false});
  }catch(error){
    // Never log raw error data; it could include auth material in third-party errors.
    console.warn('[FIREBASE_IDENTITY_CHECK]',{status:'unavailable'});
    return json({ok:false,error:'Firebase identity check temporarily unavailable'},503);
  }
}
// END LOCKED FIREBASE IDENTITY HANDSHAKE.

// --- STEP 50C: OFFICIAL Admin auth + D1 session TEST, not operational HRMIS. ---
// Intentionally off unless HRMIS_ADMIN_SESSION_TEST_ENABLED=yes AND portal closed.
// No HRMIS roles are granted via public RPC. No dashboard / applicant data access.
const ADMIN_TEST_PAGE='/__official-admin-session-test';
const ADMIN_TEST_API='/api/__official-admin-test/';
const ADMIN_TEST_COOKIE='__Host-cbms-admin-test';
const ADMIN_TEST_TTL=15*60;
function adminSessionTestEnabled_(env){
  return env.HRMIS_ADMIN_SESSION_TEST_ENABLED==='yes' && env.HRMIS_PORTAL_ENABLED==='no' &&
    env.HRMIS_OFFICIAL_RPC_ENABLED!=='yes' && env.HRMIS_ADMIN_ENROLLMENT_ENABLED!=='yes' &&
    env.HRMIS_FIREBASE_IDENTITY_CHECK_ENABLED!=='yes' && officialFirebaseConfigReady(env);
}
function adminTestCookie_(token, expire=false){
  return ADMIN_TEST_COOKIE+'='+(expire?'':token)+'; Path=/; '+
    (expire?'Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT':'Max-Age='+ADMIN_TEST_TTL)+
    '; Secure; HttpOnly; SameSite=Strict';
}
function adminTestRequestOrigin_(request,url){
  return request.headers.get('origin')===url.origin &&
    request.headers.get('x-hrmis-admin-test')==='1' &&
    request.headers.get('sec-fetch-site')==='same-origin';
}
async function adminBackendRole_(email,env){
  if(!backendReady(env))return false;
  const payload=JSON.stringify({fn:'officialAdminRoleStatus',args:[email],
    ts:Date.now(),nonce:crypto.randomUUID()});
  const signature=await sign(payload,env.HRMIS_SHARED_SECRET);
  const response=await fetch(env.GAS_WEB_APP_URL,{
    method:'POST',redirect:'follow',headers:{'content-type':'text/plain; charset=utf-8'},
    body:JSON.stringify({payload,signature}),signal:AbortSignal.timeout(15000)});
  if(!response.ok)return false;
  const bytes=await readLimited(response.body,8*1024);
  if(!bytes)return false;
  const data=JSON.parse(decodeUtf8(bytes));
  return data?.ok===true && data.value?.authorized===true;
}
// Live Firebase account status check. Disabled account and revoked-auth-time
// proof are rejected on the initial sign-in, without a service-account key.
async function adminFirebaseAccount_(idToken,identity,env){
  const key=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
  if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(key))return false;
  const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key='+encodeURIComponent(key),{
    method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({idToken}),cache:'no-store',signal:AbortSignal.timeout(10000)});
  if(!response.ok)return false;
  const data=await response.json();
  if(!Array.isArray(data?.users) || data.users.length!==1)return false;
  const account=data.users[0];
  const validSince=Number(account.validSince);
  return account.localId===identity.uid &&
    String(account.email||'').trim().toLowerCase()===identity.email &&
    account.emailVerified===true && account.disabled!==true &&
    account.validSince!=null && Number.isSafeInteger(validSince) &&
    identity.authTime>=validSince;
}
function adminTestPage_(env){
  const key=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
  if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(key))return json({ok:false,error:'Firebase not configured'},503);
  const formKey=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow">
  <title>Admin session testing | 2027 CBMS Pangantucan</title>
  <style>body{font:16px/1.55 system-ui;background:#eff7f8;color:#193d4c;padding:22px}main{background:#fff;max-width:540px;margin:auto;padding:24px;border-radius:14px;border:1px solid #bed8dc}label{display:block;margin:12px 0}input,button{font:inherit;padding:10px;width:100%;box-sizing:border-box}button{background:#135d71;color:white;border:0;border-radius:8px;margin-top:14px;cursor:pointer}button:disabled{opacity:.6}small{display:block;margin-top:14px}a{color:#135d71}</style>
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head><body>
  <main><h1>OFFICIAL Admin session test</h1><p><strong>DEVELOPMENT ONLY.</strong> Verifies approved Admin status and tests a 15-minute D1 session. No HRMIS dashboard or records are accessible.</p>
  <form id="f"><label>Firebase Admin email<input type="email" name="email" autocomplete="username" maxlength="254" required></label>
  <label>Firebase password<input type="password" name="password" autocomplete="current-password" required></label>
  <div class="cf-turnstile" data-sitekey="${formKey}" data-action="login" data-appearance="always"></div>
  <button id="login" type="submit">Test secure Admin sign-in</button></form>
  <button id="check" type="button">Check session</button><button id="logout" type="button">Log out test session</button>
  <p id="status" role="status" aria-live="polite"></p><small>Never share credentials, JWTs, cookies, or tokens. This test does not grant HRMIS access.</small>
  <p><a href="/">Return to pre-launch</a></p></main><script>
  const API_KEY=${JSON.stringify(key)};
  const f=document.getElementById('f'),message=document.getElementById('status'),button=document.getElementById('login');
  async function call(path,body){
    const options={credentials:'same-origin',cache:'no-store',headers:{'x-hrmis-admin-test':'1'}};
    if(body!==undefined){options.method='POST';options.headers['content-type']='application/json';options.body=JSON.stringify(body);}
    const response=await fetch('/api/__official-admin-test/'+path,options);
    return response.json();
  }
  f.addEventListener('submit',async event=>{
    event.preventDefault();button.disabled=true;message.textContent='Verifying…';
    const email=f.elements.email.value,password=f.elements.password.value;
    f.elements.password.value='';
    const turnstileToken=f.querySelector('[name="cf-turnstile-response"]')?.value||'';
    if(!turnstileToken){message.textContent='Complete the human verification first.';button.disabled=false;return;}
    try {
      const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(API_KEY),{
        method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}),cache:'no-store'});
      const result=await response.json();
      if(!response.ok || typeof result.idToken!=='string')throw Error('Firebase sign-in unsuccessful.');
      // Tokens are kept only in memory during this request. No browser storage.
      const authorized=await call('login',{idToken:result.idToken,turnstileToken});
      message.textContent=authorized.ok && authorized.adminSessionTest===true
        ? 'Admin authorization passed. D1 session test active for up to 15 minutes. HRMIS access remains CLOSED.'
        : 'Admin session test rejected. '+(authorized.error||'Contact administrator.');
    } catch {message.textContent='Authentication test unavailable. Please retry later.';}
    finally{button.disabled=false;if(window.turnstile)window.turnstile.reset();}
  });
  document.getElementById('check').addEventListener('click',async()=>{
    try{const result=await call('me');message.textContent=result.ok&&result.sessionValid===true
      ? 'D1 session valid, Admin role active. HRMIS access remains CLOSED.'
      : 'No valid authorized test session.';}catch{message.textContent='Session check unavailable.';}
  });
  document.getElementById('logout').addEventListener('click',async()=>{
    try{const result=await call('logout',{});message.textContent=result.ok?'Test session signed out.':'Sign-out unavailable.';}
    catch{message.textContent='Sign-out unavailable.';}
  });
  </script></body></html>`;
  return new Response(html,{status:200,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'x-frame-options':'DENY','x-content-type-options':'nosniff','referrer-policy':'same-origin',
    'content-security-policy':"default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://identitytoolkit.googleapis.com https://challenges.cloudflare.com; style-src 'unsafe-inline'; img-src 'self' data: https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}
async function adminTestRouter_(request,env,url){
  if(!adminSessionTestEnabled_(env))return json({ok:false,error:'Not found'},404);
  if(url.pathname===ADMIN_TEST_PAGE)
    return request.method==='GET'?adminTestPage_(env):json({ok:false,error:'Method not allowed'},405);
  if(!url.pathname.startsWith(ADMIN_TEST_API))return json({ok:false,error:'Not found'},404);
  const action=url.pathname.slice(ADMIN_TEST_API.length);
  if(action==='me' && request.method==='GET'){
    const token=cookieValue(request,ADMIN_TEST_COOKIE);
    try{
      const session=await getOfficialSession(env,token);
      if(!session)return json({ok:false,sessionValid:false},401);
      // Recheck OFFICIAL account role/status on every session use.
      // The email was bound to a verified Firebase identity at session creation.
      const email=session.userId;
      if(!await adminBackendRole_(email,env))return json({ok:false,sessionValid:false},403);
      return json({ok:true,sessionValid:true,adminRoleVerified:true,hrmisAccessGranted:false});
    }catch{return json({ok:false,sessionValid:false},503);}
  }
  if(request.method!=='POST' || (action!=='login' && action!=='logout'))
    return json({ok:false,error:'Not found'},404);
  if(!adminTestRequestOrigin_(request,url))return json({ok:false,error:'Origin not permitted'},403);
  if(action==='logout'){
    const token=cookieValue(request,ADMIN_TEST_COOKIE);
    try{if(token)await revokeOfficialSession(env,token);}catch{}
    const response=json({ok:true,hrmisAccessGranted:false});
    response.headers.append('set-cookie',adminTestCookie_('',true));
    return response;
  }
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON'},415);
  if(Number(request.headers.get('content-length')||0)>9000)return json({ok:false,error:'Request too large'},413);
  if(!env.AUTH_IP_LIMITER||!env.AUTH_ACCOUNT_LIMITER||!env.AUTH_DB)return json({ok:false,error:'Security not configured'},503);
  try{
    const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
    const limited=await env.AUTH_IP_LIMITER.limit({key:'official-admin-test:'+ip});
    if(!limited.success)return json({ok:false,error:'Rate limit reached'},429);
    const bytes=await readLimited(request.body,9000);
    if(!bytes)return json({ok:false,error:'Invalid request'},400);
    const body=JSON.parse(decodeUtf8(bytes));
    if(!body||Object.keys(body).some(k=>!['idToken','turnstileToken'].includes(k))||
       typeof body.idToken!=='string'||typeof body.turnstileToken!=='string')
      return json({ok:false,error:'Invalid request'},400);
    const captcha=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,'login',request);
    if(!captcha.ok)return json({ok:false,error:'Human verification rejected'},403);
    const identity=await verifyOfficialFirebaseAdminIdentity(body.idToken,env);
    if(!identity.ok || !identity.emailVerified || !identity.recentlySignedIn)
      return json({ok:false,error:'Admin identity not approved'},403);
    const accountLimit=await env.AUTH_ACCOUNT_LIMITER.limit({key:'official-admin-test:'+identity.uid});
    if(!accountLimit.success)return json({ok:false,error:'Rate limit reached'},429);
    if(!await adminFirebaseAccount_(body.idToken,identity,env))
      return json({ok:false,error:'Firebase account not active or verified'},403);
    // OFFICIAL backend independently binds email to its protected Admin property.
    if(!await adminBackendRole_(identity.email,env))
      return json({ok:false,error:'OFFICIAL Admin role not approved'},403);
    const session=await createOfficialSession(env,identity.email);
    const response=json({ok:true,adminSessionTest:true,adminRoleVerified:true,
      sessionMinutes:15,hrmisAccessGranted:false});
    response.headers.append('set-cookie',adminTestCookie_(session.token));
    return response;
  }catch{
    return json({ok:false,error:'Admin test authentication unavailable'},503);
  }
}
// --- END STEP 50C. ---

// --- STEP 51C: INDEPENDENT read-only Admin dashboard PREVIEW. ---
// This is NOT the operational Admin Dashboard and grants NO access to HRMIS RPC.
// This route MUST remain closed unless explicitly enabled for controlled review.
const ADMIN_PREVIEW_PAGE='/__official-admin-preview';
const ADMIN_PREVIEW_API='/api/__official-admin-preview/';
const ADMIN_PREVIEW_COOKIE='__Host-cbms-admin-preview';
const ADMIN_PREVIEW_SUBJECT_PREFIX='admin-preview:';
const ADMIN_PREVIEW_TTL=15*60;
function adminPreviewEnabled_(env){
  return env.HRMIS_ADMIN_DASHBOARD_PREVIEW_ENABLED==='yes' &&
    env.HRMIS_PORTAL_ENABLED==='no' &&
    env.HRMIS_OFFICIAL_RPC_ENABLED!=='yes' &&
    env.HRMIS_ADMIN_SESSION_TEST_ENABLED!=='yes' &&
    env.HRMIS_ADMIN_ENROLLMENT_ENABLED!=='yes' &&
    env.HRMIS_FIREBASE_IDENTITY_CHECK_ENABLED!=='yes' &&
    officialFirebaseConfigReady(env) && backendReady(env);
}
function adminPreviewCookie_(token,expired=false){
  const attrs='; Path=/; Secure; HttpOnly; SameSite=Strict';
  if(expired)return ADMIN_PREVIEW_COOKIE+'=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT'+attrs;
  return ADMIN_PREVIEW_COOKIE+'='+token+'; Max-Age='+ADMIN_PREVIEW_TTL+attrs;
}
function adminPreviewOrigin_(request,url){
  return request.headers.get('origin')===url.origin &&
    request.headers.get('sec-fetch-site')==='same-origin' &&
    request.headers.get('x-hrmis-admin-preview')==='1';
}
function adminPreviewPage_(env){
  const firebaseKey=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
  if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(firebaseKey))
    return json({ok:false,error:'Admin preview unavailable'},503);
  const siteKey=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow"><title>Admin Dashboard Preview | 2027 CBMS Pangantucan</title>
  <style>
  body{font:16px/1.5 system-ui,Arial;background:#eef5f7;color:#163849;margin:0;padding:24px}
  main{max-width:760px;margin:32px auto;background:white;padding:clamp(20px,5vw,38px);border-radius:16px;border:1px solid #c5d9df}
  h1{margin:0 0 6px;font-size:clamp(24px,4vw,32px)}p{color:#465d69}
  label{display:block;margin:16px 0 8px}input,button{font:inherit;box-sizing:border-box}
  input{display:block;width:100%;padding:12px;border:1px solid #8da9b4;border-radius:7px}
  button{background:#135d71;color:#fff;border:0;border-radius:8px;padding:12px 18px;cursor:pointer;margin:14px 8px 0 0}
  button:disabled{opacity:.6;cursor:not-allowed}.note{padding:12px;border-left:4px solid #976e10;background:#fff8e8}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin:22px 0}
  .item{padding:16px;border:1px solid #c7d8dd;border-radius:10px;background:#f7fafb}
  .item strong{display:block;margin-bottom:8px}.status{min-height:26px;margin-top:18px}
  [hidden]{display:none!important}a{color:#135d71}small{display:block;margin-top:22px;color:#5a6e77}
  </style><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head>
  <body><main><h1>2027 CBMS Pangantucan</h1><p><strong>Secure Admin Dashboard Preview</strong></p>
  <p class="note"><strong>Development review only.</strong> No applicant profiles, personnel data, operational RPC,
  editing, registration, or record exports are available. Public HRMIS remains closed.</p>
  <section id="auth"><h2>Authorized Admin sign-in</h2>
  <form id="f"><label>Email<input name="email" type="email" autocomplete="username" maxlength="254" required></label>
  <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
  <div class="cf-turnstile" data-sitekey="${siteKey}" data-action="login" data-appearance="always"></div>
  <button id="sign" type="submit">Secure Admin sign-in</button></form></section>
  <section id="dash" hidden><h2>Authorization status</h2>
  <div class="grid"><div class="item"><strong>Admin identity</strong><span id="identity">Verified</span></div>
  <div class="item"><strong>D1 session</strong>Valid; expires after up to 15 minutes</div>
  <div class="item"><strong>OFFICIAL Admin role</strong>Checked on each dashboard status request</div>
  <div class="item"><strong>Operational access</strong>Closed — read-only preview</div></div>
  <button type="button" id="refresh">Recheck authorization</button>
  <button type="button" id="logout">Sign out</button></section>
  <p id="msg" role="status" aria-live="polite" class="status"></p>
  <small>Never share credentials, tokens, session cookies, or private keys. <a href="/">Return to pre-launch page</a></small>
  </main><script>
  const API_KEY=${JSON.stringify(firebaseKey)};
  const auth=document.getElementById('auth'),dash=document.getElementById('dash'),
    msg=document.getElementById('msg'),form=document.getElementById('f'),sign=document.getElementById('sign');
  async function call(action,body){
    const cfg={credentials:'same-origin',cache:'no-store',headers:{'x-hrmis-admin-preview':'1'}};
    if(body!==undefined){cfg.method='POST';cfg.headers['content-type']='application/json';cfg.body=JSON.stringify(body);}
    const response=await fetch('/api/__official-admin-preview/'+action,cfg);
    let data;try{data=await response.json();}catch{data={ok:false,error:'Server response unavailable'};}
    return {ok:response.ok&&data.ok===true,data};
  }
  async function refresh(){
    const result=await call('me');
    const active=result.ok&&result.data.sessionValid===true&&result.data.adminRoleVerified===true;
    auth.hidden=active;dash.hidden=!active;
    msg.textContent=active?'OFFICIAL Admin approved. Read-only preview active; HRMIS remains CLOSED.':
      'No valid authorized preview session.';
  }
  form.addEventListener('submit',async event=>{
    event.preventDefault();sign.disabled=true;msg.textContent='Verifying Admin identity…';
    const email=form.elements.email.value,password=form.elements.password.value;
    form.elements.password.value='';
    const captcha=form.querySelector('[name="cf-turnstile-response"]')?.value||'';
    if(!captcha){msg.textContent='Please complete Cloudflare verification.';sign.disabled=false;return;}
    try{
      const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(API_KEY),{
        method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}),cache:'no-store'});
      const identity=await response.json();
      if(!response.ok||typeof identity.idToken!=='string')throw new Error('Firebase sign-in rejected');
      const verified=await call('login',{idToken:identity.idToken,turnstileToken:captcha});
      if(!verified.ok)throw new Error('OFFICIAL Admin authorization rejected');
      await refresh();
    }catch{msg.textContent='Admin sign-in unavailable or unauthorized.';}
    finally{sign.disabled=false;if(window.turnstile)window.turnstile.reset();}
  });
  document.getElementById('refresh').addEventListener('click',()=>refresh().catch(()=>{msg.textContent='Authorization check unavailable';}));
  document.getElementById('logout').addEventListener('click',async()=>{
    try{const result=await call('logout',{});await refresh();
      msg.textContent=result.ok?'Signed out; preview session revoked.':'Sign-out request failed; contact administrator.';
    }catch{auth.hidden=false;dash.hidden=true;msg.textContent='Sign-out unavailable; contact administrator.';}
  });
  refresh().catch(()=>{msg.textContent='Preview authorization check unavailable.';});
  </script></body></html>`;
  return new Response(html,{status:200,headers:{
    'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer',
    'content-security-policy':"default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://identitytoolkit.googleapis.com https://challenges.cloudflare.com; style-src 'unsafe-inline'; img-src 'self' data: https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
  }});
}
async function adminPreviewRouter_(request,env,url){
  if(!adminPreviewEnabled_(env))return json({ok:false,error:'Not found'},404);
  if(url.pathname===ADMIN_PREVIEW_PAGE)
    return request.method==='GET'?adminPreviewPage_(env):json({ok:false,error:'Method not allowed'},405);
  if(!url.pathname.startsWith(ADMIN_PREVIEW_API))return json({ok:false,error:'Not found'},404);
  const action=url.pathname.slice(ADMIN_PREVIEW_API.length);
  if(action==='me'&&request.method==='GET'){
    if(request.headers.get('x-hrmis-admin-preview')!=='1'||
       request.headers.get('sec-fetch-site')!=='same-origin')
      return json({ok:false,error:'Not authorized'},403);
    try{
      const session=await getOfficialSession(env,cookieValue(request,ADMIN_PREVIEW_COOKIE));
      if(!session||!session.userId.startsWith(ADMIN_PREVIEW_SUBJECT_PREFIX))
        return json({ok:false,sessionValid:false},401);
      const email=session.userId.slice(ADMIN_PREVIEW_SUBJECT_PREFIX.length);
      if(!await adminBackendRole_(email,env))return json({ok:false,sessionValid:false},403);
      return json({ok:true,sessionValid:true,adminRoleVerified:true,
        previewOnly:true,operationalAccess:false,sessionExpiresAt:session.expiresAt});
    }catch{return json({ok:false,error:'Authorization unavailable'},503);}
  }
  if(request.method!=='POST'||(action!=='login'&&action!=='logout'))
    return json({ok:false,error:'Not found'},404);
  if(!adminPreviewOrigin_(request,url))return json({ok:false,error:'Origin not permitted'},403);
  if(action==='logout'){
    const token=cookieValue(request,ADMIN_PREVIEW_COOKIE);
    let revoked=true;
    try{if(token)revoked=await revokeOfficialSession(env,token);}catch{revoked=false;}
    const response=json({ok:revoked,previewOnly:true,operationalAccess:false},revoked?200:503);
    response.headers.append('set-cookie',adminPreviewCookie_('',true));
    return response;
  }
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON'},415);
  if(Number(request.headers.get('content-length')||0)>9000)
    return json({ok:false,error:'Request too large'},413);
  if(!env.AUTH_IP_LIMITER||!env.AUTH_ACCOUNT_LIMITER||!env.AUTH_DB)
    return json({ok:false,error:'Security not configured'},503);
  try{
    const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
    const limited=await env.AUTH_IP_LIMITER.limit({key:'official-admin-preview:'+ip});
    if(!limited.success)return json({ok:false,error:'Rate limit reached'},429);
    const bytes=await readLimited(request.body,9000);
    if(!bytes)return json({ok:false,error:'Invalid request'},400);
    const body=JSON.parse(decodeUtf8(bytes));
    if(!body||Object.keys(body).some(k=>!['idToken','turnstileToken'].includes(k))||
       typeof body.idToken!=='string'||typeof body.turnstileToken!=='string')
      return json({ok:false,error:'Invalid request'},400);
    const captcha=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,'login',request);
    if(!captcha.ok)return json({ok:false,error:'Human verification rejected'},403);
    const identity=await verifyOfficialFirebaseAdminIdentity(body.idToken,env);
    if(!identity.ok||!identity.emailVerified||!identity.recentlySignedIn)
      return json({ok:false,error:'Admin identity not approved'},403);
    const accountLimit=await env.AUTH_ACCOUNT_LIMITER.limit({key:'official-admin-preview:'+identity.uid});
    if(!accountLimit.success)return json({ok:false,error:'Rate limit reached'},429);
    if(!await adminFirebaseAccount_(body.idToken,identity,env))
      return json({ok:false,error:'Firebase account not active or verified'},403);
    if(!await adminBackendRole_(identity.email,env))
      return json({ok:false,error:'OFFICIAL Admin role not approved'},403);
    const session=await createOfficialSession(env,ADMIN_PREVIEW_SUBJECT_PREFIX+identity.email);
    const response=json({ok:true,previewOnly:true,adminRoleVerified:true,
      operationalAccess:false,sessionMinutes:15});
    response.headers.append('set-cookie',adminPreviewCookie_(session.token));
    return response;
  }catch{return json({ok:false,error:'Admin preview authentication unavailable'},503);}
}
// --- END STEP 51C Admin preview. ---




// --- End temporary Admin enrollment ---

// --- End Turnstile double protection ---

// --- STEP 51D: AUTHORIZED READ-ONLY ADMIN DASHBOARD (NO PUBLIC PORTAL). ---
// This route is entirely independent from /api/rpc and the preview/test sessions.
// Production operational writes MUST NOT be added to this read-only endpoint.
const OFFICIAL_ADMIN_DASH_PAGE='/__official-admin-dashboard';
const OFFICIAL_ADMIN_DASH_API='/api/__official-admin-dashboard/';
const OFFICIAL_ADMIN_DASH_COOKIE='__Host-cbms-admin-dashboard';
const OFFICIAL_ADMIN_DASH_SUBJECT='admin-dashboard:';
const OFFICIAL_ADMIN_DASH_TTL=15*60;
function officialAdminDashboardEnabled_(env){
  return env.HRMIS_ADMIN_DASHBOARD_READONLY_ENABLED==='yes' &&
    env.HRMIS_PORTAL_ENABLED==='no' &&
    env.HRMIS_OFFICIAL_RPC_ENABLED!=='yes' &&
    env.HRMIS_ADMIN_DASHBOARD_PREVIEW_ENABLED!=='yes' &&
    env.HRMIS_ADMIN_SESSION_TEST_ENABLED!=='yes' &&
    env.HRMIS_ADMIN_ENROLLMENT_ENABLED!=='yes' &&
    env.HRMIS_FIREBASE_IDENTITY_CHECK_ENABLED!=='yes' &&
    officialFirebaseConfigReady(env) && backendReady(env);
}
function officialAdminDashCookie_(token,expire=false){
  const attrs='; Path=/; Secure; HttpOnly; SameSite=Strict';
  if(expire)return OFFICIAL_ADMIN_DASH_COOKIE+'=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT'+attrs;
  return OFFICIAL_ADMIN_DASH_COOKIE+'='+token+'; Max-Age='+OFFICIAL_ADMIN_DASH_TTL+attrs;
}
function officialAdminDashOrigin_(request,url){
  return request.headers.get('origin')===url.origin &&
    request.headers.get('sec-fetch-site')==='same-origin' &&
    request.headers.get('x-hrmis-admin-dashboard')==='1';
}
function officialAdminDashSameOrigin_(request){
  return request.headers.get('sec-fetch-site')==='same-origin' &&
    request.headers.get('x-hrmis-admin-dashboard')==='1';
}
async function officialAdminDashboardSummary_(email,env){
  const payload=JSON.stringify({fn:'officialAdminDashboardSummary',args:[email],
    ts:Date.now(),nonce:crypto.randomUUID()});
  const signature=await sign(payload,env.HRMIS_SHARED_SECRET);
  const response=await fetch(env.GAS_WEB_APP_URL,{
    method:'POST',redirect:'follow',headers:{'content-type':'text/plain; charset=utf-8'},
    body:JSON.stringify({payload,signature}),signal:AbortSignal.timeout(15000)});
  if(!response.ok)throw new Error('OFFICIAL backend unavailable');
  const bytes=await readLimited(response.body,16*1024);
  if(bytes===null)throw new Error('OFFICIAL response rejected');
  const parsed=JSON.parse(decodeUtf8(bytes));
  const value=parsed?.ok===true?parsed.value:null;
  if(!value||value.ok!==true||value.readOnly!==true||value.databaseType!=='OFFICIAL')
    throw new Error('OFFICIAL dashboard data unavailable');
  const names=['Users','Jobs','Applications','Applicants','Trainings'];
  const counts={};
  for(const name of names){
    const n=value.counts?.[name];
    if(!Number.isSafeInteger(n)||n<0||n>100000000)
      throw new Error('Invalid dashboard summary');
    counts[name]=n;
  }
  return counts;
}
function officialAdminDashboardPage_(env){
  const firebaseKey=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
  if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(firebaseKey))
    return json({ok:false,error:'Admin dashboard unavailable'},503);
  const siteKey=safeHtml(env.TURNSTILE_FORM_SITE_KEY);
  const html=`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow"><title>Admin Dashboard (read-only) | 2027 CBMS Pangantucan</title>
  <style>
  body{font:16px/1.5 system-ui,Arial;background:#eef5f7;color:#163849;margin:0;padding:24px}
  main{max-width:760px;margin:32px auto;background:white;padding:clamp(20px,5vw,38px);border-radius:16px;border:1px solid #c5d9df}
  h1{margin:0 0 6px;font-size:clamp(24px,4vw,32px)}p{color:#465d69}
  label{display:block;margin:16px 0 8px}input,button{font:inherit;box-sizing:border-box}
  input{display:block;width:100%;padding:12px;border:1px solid #8da9b4;border-radius:7px}
  button{background:#135d71;color:#fff;border:0;border-radius:8px;padding:12px 18px;cursor:pointer;margin:14px 8px 0 0}
  button:disabled{opacity:.6;cursor:not-allowed}.note{padding:12px;border-left:4px solid #976e10;background:#fff8e8}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin:22px 0}
  .item{padding:16px;border:1px solid #c7d8dd;border-radius:10px;background:#f7fafb}
  .item strong{display:block;margin-bottom:8px}.status{min-height:26px;margin-top:18px}
  [hidden]{display:none!important}a{color:#135d71}small{display:block;margin-top:22px;color:#5a6e77}
  </style><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head>
  <body><main><h1>2027 CBMS Pangantucan</h1><p><strong>Secure Admin Dashboard (read-only phase)</strong></p>
  <p class="note"><strong>Controlled operational dashboard — read-only phase.</strong> Aggregate record counts only. No applicant profiles, personnel details,
  editing, registration or record exports are available. The public Applicant Portal remains closed.</p>
  <section id="auth"><h2>Authorized Admin sign-in</h2>
  <form id="f"><label>Email<input name="email" type="email" autocomplete="username" maxlength="254" required></label>
  <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
  <div class="cf-turnstile" data-sitekey="${siteKey}" data-action="login" data-appearance="always"></div>
  <button id="sign" type="submit">Secure Admin sign-in</button></form></section>
  <section id="dash" hidden><h2>Authorization status</h2>
  <div class="grid"><div class="item"><strong>Admin identity</strong><span id="identity">Verified</span></div>
  <div class="item"><strong>D1 session</strong>Valid; expires after up to 15 minutes</div>
  <div class="item"><strong>OFFICIAL Admin role</strong>Rechecked for each dashboard request</div>
  <div class="item"><strong>Operational access</strong>Public portal closed; summary read-only</div></div>
  <h2>OFFICIAL database overview</h2><p>Summary counts only; no personal records are displayed.</p>
  <div class="grid" id="summary" aria-live="polite">
  <div class="item"><strong>Registered accounts</strong><span id="sumUsers">—</span></div>
  <div class="item"><strong>Job postings</strong><span id="sumJobs">—</span></div>
  <div class="item"><strong>Applications</strong><span id="sumApplications">—</span></div>
  <div class="item"><strong>Applicant records</strong><span id="sumApplicants">—</span></div>
  <div class="item"><strong>Training records</strong><span id="sumTrainings">—</span></div>
  </div>
  <button type="button" id="refresh">Refresh dashboard</button>
  <button type="button" id="logout">Sign out</button></section>
  <p id="msg" role="status" aria-live="polite" class="status"></p>
  <small>Never share credentials, tokens, session cookies, or private keys. <a href="/">Return to pre-launch page</a></small>
  </main><script>
  const API_KEY=${JSON.stringify(firebaseKey)};
  const auth=document.getElementById('auth'),dash=document.getElementById('dash'),
    msg=document.getElementById('msg'),form=document.getElementById('f'),sign=document.getElementById('sign');
  async function call(action,body){
    const cfg={credentials:'same-origin',cache:'no-store',headers:{'x-hrmis-admin-dashboard':'1'}};
    if(body!==undefined){cfg.method='POST';cfg.headers['content-type']='application/json';cfg.body=JSON.stringify(body);}
    const response=await fetch('/api/__official-admin-dashboard/'+action,cfg);
    let data;try{data=await response.json();}catch{data={ok:false,error:'Server response unavailable'};}
    return {ok:response.ok&&data.ok===true,data};
  }
  async function refresh(){
    const result=await call('me');
    const active=result.ok&&result.data.sessionValid===true&&result.data.adminRoleVerified===true;
    auth.hidden=active;dash.hidden=!active;
    msg.textContent=active?'OFFICIAL Admin approved. Read-only dashboard active; public portal CLOSED.':
      'No valid authorized dashboard session.';
    if(active)await loadSummary();
    else clearSummary();
  }
  const metricIds=['Users','Jobs','Applications','Applicants','Trainings'];
  function clearSummary(){for(const name of metricIds)document.getElementById('sum'+name).textContent='—';}
  async function loadSummary(){
    clearSummary();
    const result=await call('summary');
    if(!result.ok||!result.data||result.data.readOnly!==true){
      msg.textContent='Dashboard summary unavailable; no records disclosed.';
      return;
    }
    for(const name of metricIds){
      const count=result.data.counts?.[name];
      document.getElementById('sum'+name).textContent=Number.isSafeInteger(count)&&count>=0
        ?count.toLocaleString('en-PH'):'—';
    }
  }
  form.addEventListener('submit',async event=>{
    event.preventDefault();sign.disabled=true;msg.textContent='Verifying Admin identity…';
    const email=form.elements.email.value,password=form.elements.password.value;
    form.elements.password.value='';
    const captcha=form.querySelector('[name="cf-turnstile-response"]')?.value||'';
    if(!captcha){msg.textContent='Please complete Cloudflare verification.';sign.disabled=false;return;}
    try{
      const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(API_KEY),{
        method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}),cache:'no-store'});
      const identity=await response.json();
      if(!response.ok||typeof identity.idToken!=='string')throw new Error('Firebase sign-in rejected');
      const verified=await call('login',{idToken:identity.idToken,turnstileToken:captcha});
      if(!verified.ok)throw new Error('OFFICIAL Admin authorization rejected');
      await refresh();
    }catch{msg.textContent='Admin sign-in unavailable or unauthorized.';}
    finally{sign.disabled=false;if(window.turnstile)window.turnstile.reset();}
  });
  document.getElementById('refresh').addEventListener('click',()=>refresh().catch(()=>{msg.textContent='Authorization check unavailable';}));
  document.getElementById('logout').addEventListener('click',async()=>{
    try{const result=await call('logout',{});await refresh();
      msg.textContent=result.ok?'Signed out; dashboard session revoked.':'Sign-out request failed; contact administrator.';
    }catch{auth.hidden=false;dash.hidden=true;msg.textContent='Sign-out unavailable; contact administrator.';}
  });
  refresh().catch(()=>{msg.textContent='Dashboard authorization check unavailable.';});
  </script></body></html>`;
  return new Response(html,{status:200,headers:{
    'content-type':'text/html; charset=utf-8','cache-control':'no-store',
    'x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer',
    'content-security-policy':"default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://identitytoolkit.googleapis.com https://challenges.cloudflare.com; style-src 'unsafe-inline'; img-src 'self' data: https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
  }});
}

async function officialAdminDashboardRouter_(request,env,url){
  if(!officialAdminDashboardEnabled_(env))return json({ok:false,error:'Not found'},404);
  if(url.pathname===OFFICIAL_ADMIN_DASH_PAGE)
    return request.method==='GET'?officialAdminDashboardPage_(env):json({ok:false,error:'Method not allowed'},405);
  if(!url.pathname.startsWith(OFFICIAL_ADMIN_DASH_API))return json({ok:false,error:'Not found'},404);
  const action=url.pathname.slice(OFFICIAL_ADMIN_DASH_API.length);
  if((action==='me'||action==='summary') && request.method==='GET'){
    if(!officialAdminDashSameOrigin_(request))return json({ok:false,error:'Not authorized'},403);
    try{
      const session=await getOfficialSession(env,cookieValue(request,OFFICIAL_ADMIN_DASH_COOKIE));
      if(!session||!session.userId.startsWith(OFFICIAL_ADMIN_DASH_SUBJECT))
        return json({ok:false,sessionValid:false},401);
      const email=session.userId.slice(OFFICIAL_ADMIN_DASH_SUBJECT.length);
      // Independently check active OFFICIAL Admin status on EVERY sensitive request.
      if(!await adminBackendRole_(email,env))return json({ok:false,sessionValid:false},403);
      if(action==='me')return json({ok:true,sessionValid:true,adminRoleVerified:true,
        readOnly:true,publicPortalOpen:false,sessionExpiresAt:session.expiresAt});
      if(!env.RPC_LIMITER)return json({ok:false,error:'Security not configured'},503);
      const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
      const quota=await env.RPC_LIMITER.limit({key:'admin-dash-readonly:'+ip});
      if(!quota.success)return json({ok:false,error:'Rate limit reached'},429);
      const counts=await officialAdminDashboardSummary_(email,env);
      return json({ok:true,readOnly:true,counts});
    }catch{return json({ok:false,error:'Authorized dashboard unavailable'},503);}
  }
  if(request.method!=='POST'||(action!=='login'&&action!=='logout'))
    return json({ok:false,error:'Not found'},404);
  if(!officialAdminDashOrigin_(request,url))return json({ok:false,error:'Origin not permitted'},403);
  if(action==='logout'){
    const token=cookieValue(request,OFFICIAL_ADMIN_DASH_COOKIE);
    let revoked=true;
    try{if(token)revoked=await revokeOfficialSession(env,token);}catch{revoked=false;}
    const response=json({ok:revoked,readOnly:true},revoked?200:503);
    response.headers.append('set-cookie',officialAdminDashCookie_('',true));
    return response;
  }
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON'},415);
  if(Number(request.headers.get('content-length')||0)>9000)
    return json({ok:false,error:'Request too large'},413);
  if(!env.AUTH_IP_LIMITER||!env.AUTH_ACCOUNT_LIMITER||!env.AUTH_DB)
    return json({ok:false,error:'Security not configured'},503);
  try{
    const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
    const limited=await env.AUTH_IP_LIMITER.limit({key:'admin-dash-login:'+ip});
    if(!limited.success)return json({ok:false,error:'Rate limit reached'},429);
    const bytes=await readLimited(request.body,9000);
    if(!bytes)return json({ok:false,error:'Invalid request'},400);
    const body=JSON.parse(decodeUtf8(bytes));
    if(!body||Object.keys(body).some(k=>!['idToken','turnstileToken'].includes(k))||
       typeof body.idToken!=='string'||typeof body.turnstileToken!=='string')
      return json({ok:false,error:'Invalid request'},400);
    const captcha=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,'login',request);
    if(!captcha.ok)return json({ok:false,error:'Human verification rejected'},403);
    const identity=await verifyOfficialFirebaseAdminIdentity(body.idToken,env);
    if(!identity.ok||!identity.emailVerified||!identity.recentlySignedIn)
      return json({ok:false,error:'Admin identity not approved'},403);
    const accountLimit=await env.AUTH_ACCOUNT_LIMITER.limit({key:'admin-dash-login:'+identity.uid});
    if(!accountLimit.success)return json({ok:false,error:'Rate limit reached'},429);
    if(!await adminFirebaseAccount_(body.idToken,identity,env))
      return json({ok:false,error:'Firebase account not active or verified'},403);
    if(!await adminBackendRole_(identity.email,env))
      return json({ok:false,error:'OFFICIAL Admin role not approved'},403);
    const session=await createOfficialSession(env,OFFICIAL_ADMIN_DASH_SUBJECT+identity.email);
    const response=json({ok:true,readOnly:true,adminRoleVerified:true,
      publicPortalOpen:false,sessionMinutes:15});
    response.headers.append('set-cookie',officialAdminDashCookie_(session.token));
    return response;
  }catch{return json({ok:false,error:'Admin dashboard authentication unavailable'},503);}
}
// --- END STEP 51D. ---

// STEP 52: Production Admin authentication. Independent of development/read-only sessions.
// All Admin HRMIS operations require a D1 cookie + rechecked OFFICIAL Admin role.
const OFFICIAL_ADMIN_OP_COOKIE='__Host-cbms-admin-operational';
const OFFICIAL_ADMIN_OP_PREFIX='admin-operational:';
const OFFICIAL_ADMIN_OP_SENTINEL='__firebase_d1_admin__';
const OFFICIAL_ADMIN_OP_TTL=15*60;
function adminOpCookie_(token,clear=false){
  const base='; Path=/; Secure; HttpOnly; SameSite=Strict';
  return clear
    ? OFFICIAL_ADMIN_OP_COOKIE+'=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT'+base
    : OFFICIAL_ADMIN_OP_COOKIE+'='+token+'; Max-Age='+OFFICIAL_ADMIN_OP_TTL+base;
}
function adminOpEnabled_(env){
  return portalEnabled(env) && env.HRMIS_OFFICIAL_RPC_ENABLED==='yes' &&
    backendReady(env) && turnstileReady(env) && officialFirebaseConfigReady(env);
}
async function adminOpIdentity_(request,env){
  const session=await getOfficialSession(env,cookieValue(request,OFFICIAL_ADMIN_OP_COOKIE));
  if(!session || !session.userId.startsWith(OFFICIAL_ADMIN_OP_PREFIX))return null;
  const email=session.userId.slice(OFFICIAL_ADMIN_OP_PREFIX.length);
  if(!email || !await adminBackendRole_(email,env))return null;
  return {email,expiresAt:Math.min(session.expiresAt,Math.floor(Date.now()/1000)+OFFICIAL_ADMIN_OP_TTL)};
}
function adminOpOrigin_(request,url){
  return request.headers.get('origin')===url.origin &&
    request.headers.get('sec-fetch-site')==='same-origin';
}
async function adminOpRouter_(request,env,url){
  if(!adminOpEnabled_(env))return json({ok:false,error:'Operational Admin gateway is closed'},403);
  const action=url.pathname.slice('/api/admin-auth/'.length);
  if(action==='config' && request.method==='GET'){
    const key=String(env.HRMIS_FIREBASE_WEB_API_KEY||'');
    if(!/^AIza[A-Za-z0-9_-]{30,80}$/.test(key))return json({ok:false,error:'Admin sign-in unavailable'},503);
    return json({ok:true,firebaseWebApiKey:key}); // Firebase client API key is public, NOT a service key.
  }
  if(action==='me' && request.method==='GET'){
    if(request.headers.get('sec-fetch-site')!=='same-origin')return json({ok:false,error:'Origin not permitted'},403);
    try{
      const principal=await adminOpIdentity_(request,env);
      if(!principal)return json({ok:false,error:'Admin session expired. Please sign in again.'},401);
      return json({ok:true,user:{email:principal.email,name:principal.email,role:'Admin'},
        token:OFFICIAL_ADMIN_OP_SENTINEL,expiresAt:principal.expiresAt});
    }catch{return json({ok:false,error:'Admin authorization unavailable'},503);}
  }
  if((action!=='login'&&action!=='logout') || request.method!=='POST')
    return json({ok:false,error:'Not found'},404);
  if(!adminOpOrigin_(request,url))return json({ok:false,error:'Origin not permitted'},403);
  if(action==='logout'){
    const old=cookieValue(request,OFFICIAL_ADMIN_OP_COOKIE);
    let ok=true;
    try{if(old)ok=await revokeOfficialSession(env,old);}catch{ok=false;}
    const response=json({ok},ok?200:503);
    response.headers.append('set-cookie',adminOpCookie_('',true));
    return response;
  }
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON'},415);
  if(Number(request.headers.get('content-length')||0)>9000)
    return json({ok:false,error:'Request too large'},413);
  if(!env.AUTH_DB||!env.AUTH_IP_LIMITER||!env.AUTH_ACCOUNT_LIMITER)
    return json({ok:false,error:'Authentication protection unavailable'},503);
  try{
    const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
    const limit=await env.AUTH_IP_LIMITER.limit({key:'admin-op-login:'+ip});
    if(!limit.success)return json({ok:false,error:'Too many login attempts'},429);
    const bytes=await readLimited(request.body,9000);
    if(!bytes)return json({ok:false,error:'Invalid request'},400);
    const body=JSON.parse(decodeUtf8(bytes));
    if(!body || Object.keys(body).some(k=>!['idToken','turnstileToken'].includes(k)) ||
       typeof body.idToken!=='string' || body.idToken.length>5000 ||
       typeof body.turnstileToken!=='string' || body.turnstileToken.length>3000)
      return json({ok:false,error:'Invalid request'},400);
    const captcha=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,'login',request);
    if(!captcha.ok)return json({ok:false,error:'Human verification rejected'},403);
    const identity=await verifyOfficialFirebaseAdminIdentity(body.idToken,env);
    if(!identity.ok || !identity.emailVerified || !identity.recentlySignedIn)
      return json({ok:false,error:'Admin identity not approved'},403);
    const accountLimit=await env.AUTH_ACCOUNT_LIMITER.limit({key:'admin-op-login:'+identity.uid});
    if(!accountLimit.success)return json({ok:false,error:'Too many login attempts'},429);
    if(!await adminFirebaseAccount_(body.idToken,identity,env) ||
       !await adminBackendRole_(identity.email,env))
      return json({ok:false,error:'OFFICIAL Admin authorization rejected'},403);
    const session=await createOfficialSession(env,OFFICIAL_ADMIN_OP_PREFIX+identity.email);
    const response=json({ok:true,token:OFFICIAL_ADMIN_OP_SENTINEL,
      user:{email:identity.email,name:identity.email,role:'Admin'},sessionMinutes:15});
    response.headers.append('set-cookie',adminOpCookie_(session.token));
    return response;
  }catch{return json({ok:false,error:'Secure Admin login unavailable'},503);}
}
// END STEP 52.

// STEP 53: Applicant-only PBKDF2 + D1 sessions. No legacy GAS auth token is accepted.
const APPLICANT_COOKIE='__Host-cbms-applicant';
const APPLICANT_SUBJECT='applicant:';
const APPLICANT_MARKER='__d1_applicant__';
const APPLICANT_TTL=2*60*60;
const APPLICANT_RPC=new Set([
  'whoami','getHeaderProfile','getApplicantProfile','updateApplicantProfile','getFormConfig',
  'listJobs','myApplications','dashboardStats','getApplication','getDocument',
  'listAttendance','listTrainings','getExamAttempt','myExams','startExam',
  'submitExam','reportExamMultiTab','submitApplication','finalizeApplication',
  'uploadDoc','uploadResubmissionDoc','getPersonnelPhotoData'
]);
function applicantCookie_(token, clear=false){
  const base='; Path=/; Secure; HttpOnly; SameSite=Strict';
  return clear
    ? APPLICANT_COOKIE+'=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT'+base
    : APPLICANT_COOKIE+'='+token+'; Max-Age='+APPLICANT_TTL+base;
}
function applicantEmail_(value){
  if(typeof value!=='string')return null;
  const email=value.trim().toLowerCase();
  return email.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)?email:null;
}
function applicantRequestOrigin_(request,url){
  return request.headers.get('origin')===url.origin &&
    request.headers.get('sec-fetch-site')==='same-origin';
}
function sameOriginGet_(request){return request.headers.get('sec-fetch-site')==='same-origin';}
function applicantReady_(env){return env.HRMIS_OFFICIAL_RPC_ENABLED==='yes' &&
  portalEnabled(env) && backendReady(env) && !!env.AUTH_DB &&
  !!env.AUTH_IP_LIMITER && !!env.AUTH_ACCOUNT_LIMITER;}
async function bridgeCall_(env,fn,args,auth){
  if(!backendReady(env)) throw new Error('Backend bridge unavailable');
  const payload=JSON.stringify({fn,args,ts:Date.now(),nonce:crypto.randomUUID(),
    ...(auth?{auth}:{})});
  const signature=await sign(payload,env.HRMIS_SHARED_SECRET);
  const response=await fetch(env.GAS_WEB_APP_URL,{
    method:'POST',redirect:'follow',headers:{'content-type':'text/plain; charset=utf-8'},
    body:JSON.stringify({payload,signature}),signal:AbortSignal.timeout(30000)
  });
  if(!response.ok)throw new Error('Google backend temporarily unavailable');
  const output=await readLimited(response.body,MAX_BACKEND_BYTES);
  if(output===null)throw new Error('Backend response exceeded limit');
  let data;try{data=JSON.parse(decodeUtf8(output));}catch{throw new Error('Invalid backend response');}
  if(!data || typeof data.ok!=='boolean')throw new Error('Invalid backend response');
  return data;
}
async function applicantStatus_(email,env){
  const r=await bridgeCall_(env,'officialApplicantRoleStatus',[email]);
  if(!r.ok || !r.value?.authorized || !r.value?.tag ||
     r.value.email?.trim().toLowerCase()!==email)return null;
  return {email,name:String(r.value.name||email).slice(0,200),tag:r.value.tag};
}
async function applicantPrincipal_(request,env){
  const session=await getOfficialSession(env,cookieValue(request,APPLICANT_COOKIE));
  if(!session || !session.userId.startsWith(APPLICANT_SUBJECT))return null;
  const email=applicantEmail_(session.userId.slice(APPLICANT_SUBJECT.length));
  if(!email)return null;
  const tag=await officialApplicantCredentialTag(env,email);
  return tag?{email,tag,expiresAt:session.expiresAt}:null;
}
async function applicantMe_(request,env){
  if(!sameOriginGet_(request))return json({ok:false,error:'Origin not permitted'},403);
  if(!applicantReady_(env))return json({ok:false,error:'Applicant gateway closed'},403);
  try{
    const principal=await applicantPrincipal_(request,env);
    if(!principal)return json({ok:false,error:'Applicant session expired'},401);
    const status=await applicantStatus_(principal.email,env);
    if(!status || status.tag!==principal.tag)return json({ok:false,error:'Applicant session expired'},401);
    return json({ok:true,user:{email:status.email,name:status.name,role:'Applicant'},
      expiresAt:principal.expiresAt});
  }catch{return json({ok:false,error:'Applicant authentication unavailable'},503);}
}
function randomPlaceholder_(){
  // GAS never stores the user-selected password. Non-recoverable random sentinel.
  return crypto.randomUUID()+crypto.randomUUID();
}
// END STEP 53.

export default {
 async fetch(request,env) {
   const url=new URL(request.url);
   // Browser tab icons remain available while portal is locked.
   if((url.pathname==='/pangantucan-icon.png'||url.pathname==='/favicon.ico') &&
      (request.method==='GET'||request.method==='HEAD'))
     return addHeaders(await env.ASSETS.fetch(request));
   if (url.pathname==='/api/health') {
    if(request.method!=='GET') return json({ok:false,error:'Method not allowed'},405);
    return json({ok:true,environment:'official',portalEnabled:portalEnabled(env),
      turnstileConfigured:turnstileReady(env),formTestEnabled:env.HRMIS_TURNSTILE_FORM_TEST_ENABLED==='yes',
      backendConfigured:backendReady(env),build:'2026-11-18-step54L-kdf-compat'});
  }
  // IMPORTANT: when the applicant portal is CLOSED, human verification can still
  // be tested on THIS SAME OFFICIAL Worker. No operational HRMIS routes are enabled.
  if (!portalEnabled(env)) {
    if(!turnstileReady(env)) {
      if(url.pathname==='/' && request.method==='GET')return noPortalConfigPage();
      return json({ok:false,error:'Portal remains locked; Turnstile not fully configured'},503);
    }
    if(url.pathname==='/__gate/verify')return onGateVerify(request,env);
    if(!(await cookieValid(request,env))) {
      if(request.method==='GET' && (url.pathname==='/'||url.pathname==='/index.html'))return entryPage(env);
      return json({ok:false,error:'Human verification required; HRMIS portal remains closed'},403);
    }
    if(url.pathname==='/__turnstile-test' && env.HRMIS_TURNSTILE_FORM_TEST_ENABLED==='yes') {
      return request.method==='GET'?demoPage(env):json({ok:false,error:'Method not allowed'},405);
    }
    if(url.pathname.startsWith('/__turnstile-test/')&&env.HRMIS_TURNSTILE_FORM_TEST_ENABLED==='yes')
      return verifyDemoForm(request,env,url);
    // Allowed only after a successful entrance verification; public applicant routes remain blocked.
    if (url.pathname==='/__applicant-kdf-selftest') {
      if(request.method!=='GET')return json({ok:false,error:'Method not allowed'},405);
      if(!env.AUTH_IP_LIMITER)return json({ok:false,error:'Diagnostic rate limiter unavailable'},503);
      const ip=String(request.headers.get('cf-connecting-ip')||'unknown').slice(0,100);
      try {
        const quota=await env.AUTH_IP_LIMITER.limit({key:'locked-applicant-kdf:'+ip});
        if(!quota.success)return json({ok:false,error:'Diagnostic rate limited'},429);
        const check=await officialApplicantKdfSelfTest(env);
        const ok=check.schemaReady && check.pepperConfigured && check.workFactorReady;
        return json({ok,portalLocked:true,...check},ok?200:503);
      } catch {return json({ok:false,error:'Diagnostic unavailable'},503);}
    }
    if (url.pathname==='/api/bridge-check') return lockedBridgeCheck(request,env);
    if (url.pathname===ADMIN_ENROLL_PATH) return adminEnroll_(request,env,url);
    if (url.pathname===FIREBASE_PROBE_PAGE || url.pathname===FIREBASE_PROBE_API)
      return firebaseProbe_(request,env,url);
    if (url.pathname===ADMIN_TEST_PAGE || url.pathname.startsWith(ADMIN_TEST_API))
      return adminTestRouter_(request,env,url);
    if (url.pathname===ADMIN_PREVIEW_PAGE || url.pathname.startsWith(ADMIN_PREVIEW_API))
      return adminPreviewRouter_(request,env,url);
    if (url.pathname===OFFICIAL_ADMIN_DASH_PAGE || url.pathname.startsWith(OFFICIAL_ADMIN_DASH_API))
      return officialAdminDashboardRouter_(request,env,url);
    // The real index.html and ALL /api/rpc calls remain blocked in locked mode.
    return prelaunch(request,env,url);
  }
  if (!backendReady(env)) return json({ok:false,error:'Official backend is not configured'},503);
  if (!turnstileReady(env)) return json({ok:false,error:'Turnstile protection is not configured'},503);
  if (url.pathname==='/__gate/verify') return onGateVerify(request,env);
  if (!(await cookieValid(request,env))) return entryRequired(request,env);
  if (url.pathname==='/api/applicant-auth/me') {
    if(request.method!=='GET')return json({ok:false,error:'Method not allowed'},405);
    return applicantMe_(request,env);
  }
  if (url.pathname.startsWith('/api/admin-auth/')) return adminOpRouter_(request,env,url);
  if (url.pathname==='/api/security-config') {
    if(request.method!=='GET') return json({ok:false,error:'Method not allowed'},405);
    return json({ok:true,formSiteKey:env.TURNSTILE_FORM_SITE_KEY});
  }
   if (url.pathname !== '/api/rpc') {
     const uiRoute=hrmisAppRoute_(url.pathname);
     if(uiRoute && (request.method==='GET'||request.method==='HEAD')){
       // An address is not an identity: confirm active cookie session before protected shell.
       if(uiRoute.kind==='admin'){
         let principal=null;
         try{principal=await adminOpIdentity_(request,env);}catch{return json({ok:false,error:'Admin authorization temporarily unavailable'},503);}
         if(!principal)return Response.redirect(url.origin+'/auth/admin',302);
       }else if(uiRoute.kind==='applicant'){
         let valid=false;
         try{
           const principal=await applicantPrincipal_(request,env);
           if(principal){const status=await applicantStatus_(principal.email,env);valid=!!(status&&status.tag===principal.tag);}
         }catch{return json({ok:false,error:'Applicant authorization temporarily unavailable'},503);}
         if(!valid)return Response.redirect(url.origin+'/auth/applicant',302);
       }
       const shell=new URL('/index.html',url);
       return addHeaders(await env.ASSETS.fetch(new Request(shell,{method:request.method})));
     }
     if (url.pathname.startsWith('/api/')) return json({ok:false,error:'Not found'},404);
    if (request.method!=='GET' && request.method!=='HEAD') return json({ok:false,error:'Method not allowed'},405);
    return addHeaders(await env.ASSETS.fetch(request));
  }
  if(request.method!=='POST') return json({ok:false,error:'Method not allowed'},405);
  if(env.HRMIS_OFFICIAL_RPC_ENABLED!=='yes')return json({ok:false,error:'Operational RPC remains locked'},403);
  if(!applicantRequestOrigin_(request,url)) return json({ok:false,error:'Origin not permitted'},403);
  if(!(request.headers.get('content-type')||'').toLowerCase().startsWith('application/json'))
    return json({ok:false,error:'Expected JSON request'},415);
  const headerLength=Number(request.headers.get('content-length')||0);
  if(!Number.isFinite(headerLength) || headerLength>MAX_REQUEST_BYTES) return json({ok:false,error:'Request too large'},413);
  try {
    const incoming=await readLimited(request.body,MAX_REQUEST_BYTES);
    if(incoming===null) return json({ok:false,error:'Request too large'},413);
    let body;
    try {body=JSON.parse(decodeUtf8(incoming));} catch{return json({ok:false,error:'Invalid JSON request'},400);}
    if(!body || typeof body.fn!=='string' || !ALLOWED.has(body.fn) || !Array.isArray(body.args) || body.args.length>20)
      return json({ok:false,error:'Unsupported HRMIS operation'},400);
    const limit=await rateLimited(request,env,body.fn,body.args);
    if(limit==='missing') return json({ok:false,error:'Gateway rate limits are not configured'},503);
    if(limit==='limit') return json({ok:false,error:'Too many requests. Try again later.'},429);
    if (Object.hasOwn(CAPTCHA_METHOD_ACTION,body.fn)) {
      const verified=await siteVerify(body.turnstileToken,env.TURNSTILE_FORM_SECRET,
        CAPTCHA_METHOD_ACTION[body.fn],request);
      if(!verified.ok) return json({ok:false,error:REJECT_CAPTCHA},403);
    }
    // Only explicit Admin-mode calls carry a Worker-verified principal.
    // The browser-supplied marker is NEVER itself an authorization credential.
    if(body.admin!==undefined && body.admin!==true)return json({ok:false,error:'Invalid Admin mode'},400);
    let adminAssertion=null;
    if(body.admin===true){
      if(body.args[0]!==OFFICIAL_ADMIN_OP_SENTINEL ||
         ['login','logout','startRegistration','verifyRegistration','forgotStart','forgotFinish','resendCode'].includes(body.fn))
        return json({ok:false,error:'Admin request not permitted'},403);
      const principal=await adminOpIdentity_(request,env);
      if(!principal)return json({ok:false,error:'Admin session expired. Please sign in again.'},401);
      adminAssertion={kind:'admin-d1',email:principal.email};
    }
    // Authentication is cookie-backed. Legacy GAS bearer tokens are forbidden in live RPC.
    if(body.admin===true && body.applicant===true)
      return json({ok:false,error:'Conflicting authentication mode'},403);
    if(body.applicant!==undefined && body.applicant!==true)
      return json({ok:false,error:'Invalid Applicant mode'},400);
    if(!PUBLIC_RPC.has(body.fn)){
      if(body.admin!==true && body.applicant!==true)
        return json({ok:false,error:'Verified session required'},401);
      if(body.applicant===true &&
         (body.args[0]!==APPLICANT_MARKER || !APPLICANT_RPC.has(body.fn)))
        return json({ok:false,error:'Applicant operation not permitted'},403);
    }
    if(body.fn==='login'){
      if(body.admin || body.applicant || !applicantReady_(env))
        return json({ok:false,error:'Applicant sign-in unavailable'},403);
      const [providedEmail,password,loginPortal]=body.args;
      const email=applicantEmail_(providedEmail);
      if(!email || typeof password!=='string' || loginPortal!=='applicant')
        return json({ok:false,error:'Invalid sign-in'},400);
      try{
        const accountDigest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(email));
        const accountLimited=await env.AUTH_ACCOUNT_LIMITER.limit({key:'app-login:'+encodeB64Url(accountDigest)});
        if(!accountLimited.success)return json({ok:false,error:'Too many sign-in attempts'},429);
        const status=await applicantStatus_(email,env);
        const verified=await verifyOfficialCredential(env,email,password,status?.tag||'');
        if(!status || !verified)return json({ok:false,error:'Invalid email or password'},401);
        const session=await createOfficialSession(env,APPLICANT_SUBJECT+email);
        const response=json({ok:true,value:{token:APPLICANT_MARKER,
          user:{email,name:status.name,role:'Applicant',ref:email,portal:'applicant'},portal:'applicant'}});
        response.headers.append('set-cookie',applicantCookie_(session.token));
        return response;
      }catch{return json({ok:false,error:'Applicant login temporarily unavailable'},503);}
    }
    if(body.fn==='logout'){
      if(body.admin || body.args[0]!==APPLICANT_MARKER || body.applicant!==true)
        return json({ok:false,error:'Invalid logout request'},403);
      let revoked=true;
      try{
        const raw=cookieValue(request,APPLICANT_COOKIE);
        if(raw)revoked=await revokeOfficialSession(env,raw);
      }catch{revoked=false;}
      const response=json({ok:revoked,value:{ok:revoked}},revoked?200:503);
      response.headers.append('set-cookie',applicantCookie_('',true));
      return response;
    }
    if(['startRegistration','verifyRegistration','forgotFinish'].includes(body.fn)){
      if(body.admin || body.applicant || !applicantReady_(env))
        return json({ok:false,error:'Registration or reset unavailable'},403);
      if(!await officialCredentialSchemaReady(env) || !await officialSessionSchemaReady(env))
        return json({ok:false,error:'Applicant security storage unavailable'},503);
      const password=body.fn==='startRegistration'?body.args[0]?.password:
        body.fn==='verifyRegistration'?body.args[3]:body.args[2];
      try{validateOfficialApplicantPassword(password);}
      catch{return json({ok:false,error:'Applicant password must contain at least 6 characters (no uppercase, number or symbol required).'},400);}
      let backendArgs;
      if(body.fn==='startRegistration'){
        const registration=body.args[0];
        if(!registration || typeof registration!=='object' || Array.isArray(registration))
          return json({ok:false,error:'Invalid registration request'},400);
        backendArgs=[{...registration,password:randomPlaceholder_()}];
      } else if(body.fn==='verifyRegistration'){
        if(body.args.length!==4)return json({ok:false,error:'Registration session expired; restart registration'},400);
        backendArgs=body.args.slice(0,3);
      } else {
        backendArgs=[body.args[0],body.args[1],randomPlaceholder_()];
      }
      const result=await bridgeCall_(env,body.fn,backendArgs);
      if(!result.ok)return json({ok:false,error:String(result.error||'Verification failed').slice(0,250)},400);
      if(body.fn==='startRegistration')return json({ok:true,value:result.value});
      const email=applicantEmail_(body.args[0]);
      try{
        if(!email)throw new Error('Invalid Applicant email');
        const status=await applicantStatus_(email,env);
        if(!status)throw new Error('Verified account unavailable');
        // Password reset changes GAS password fingerprint BEFORE D1, so any old
        // sessions/credentials fail the GAS-binding check if D1 becomes unavailable.
        await revokeOfficialUserSessions(env,APPLICANT_SUBJECT+email);
        await enrollOfficialCredential(env,email,password,status.tag);
        return json({ok:true,value:result.value});
      }catch{
        return json({ok:false,error:body.fn==='verifyRegistration'
          ?'Account verified, but secure sign-in setup did not finish. Use Forgot Password to recover your account.'
          :'Email reset was accepted, but secure sign-in update did not finish. Request another password reset after service is restored.'},503);
      }
    }
    let applicantAssertion=null;
    if(body.applicant===true){
      if(body.args[0]!==APPLICANT_MARKER || !APPLICANT_RPC.has(body.fn))
        return json({ok:false,error:'Applicant operation not permitted'},403);
      const principal=await applicantPrincipal_(request,env);
      if(!principal)return json({ok:false,error:'Applicant session expired. Please sign in again.'},401);
      applicantAssertion={kind:'applicant-d1',email:principal.email,tag:principal.tag};
    }
    const forwardedArgs=[...body.args];
    if(body.applicant===true)forwardedArgs[0]=APPLICANT_MARKER;
    const response=await bridgeCall_(env,body.fn,forwardedArgs,adminAssertion||applicantAssertion);
    if(!response.ok)return json({ok:false,error:String(response.error||'Operation failed').replace(/[\r\n]/g,' ').slice(0,250)},400);
    return json({ok:true,value:response.value});
  } catch {
    // Never expose Google IDs, credentials or internal backend stack traces to visitors.
    return json({ok:false,error:'HRMIS gateway unavailable. Please retry.'},502);
  }
 }
};
