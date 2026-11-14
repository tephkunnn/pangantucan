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
  if (url.pathname !== '/' && url.pathname !== '/index.html') return json({ok:false,error:'Portal is not yet open'},404);
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ok:false,error:'Portal is not yet open'},503);
  // No functional applicant UI is exposed while locked.
  const splash=new URL('/prelaunch.html',url);
  return addHeaders(await env.ASSETS.fetch(new Request(splash, {method: request.method})));
}

export default {
 async fetch(request,env) {
  const url=new URL(request.url);
  if (url.pathname==='/api/health') {
    if(request.method!=='GET') return json({ok:false,error:'Method not allowed'},405);
    return json({ok:true,environment:'official-candidate',portalEnabled:portalEnabled(env),backendConfigured:backendReady(env),build:'48c-gateway-candidate-1'});
  }
  if (!portalEnabled(env)) return prelaunch(request,env,url);
  if (!backendReady(env)) return json({ok:false,error:'Official backend is not configured'},503);
  if (url.pathname !== '/api/rpc') {
    if (url.pathname.startsWith('/api/')) return json({ok:false,error:'Not found'},404);
    if (request.method!=='GET' && request.method!=='HEAD') return json({ok:false,error:'Method not allowed'},405);
    return addHeaders(await env.ASSETS.fetch(request));
  }
  if(request.method!=='POST') return json({ok:false,error:'Method not allowed'},405);
  const origin=request.headers.get('origin');
  if(origin && origin!==url.origin) return json({ok:false,error:'Origin not permitted'},403);
  if((request.headers.get('sec-fetch-site')||'').toLowerCase()==='cross-site') return json({ok:false,error:'Origin not permitted'},403);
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
    const payload=JSON.stringify({fn:body.fn,args:body.args,ts:Date.now(),nonce:crypto.randomUUID()});
    const signature=await sign(payload,env.HRMIS_SHARED_SECRET);
    const backendResponse=await fetch(env.GAS_WEB_APP_URL,{
      method:'POST',redirect:'follow',headers:{'content-type':'text/plain; charset=utf-8'},
      body:JSON.stringify({payload,signature}),signal:AbortSignal.timeout(30000)
    });
    if(!backendResponse.ok) return json({ok:false,error:'Google backend temporarily unavailable'},502);
    const output=await readLimited(backendResponse.body,MAX_BACKEND_BYTES);
    if(output===null) return json({ok:false,error:'Backend reply exceeded limit'},502);
    let result;
    try {result=JSON.parse(decodeUtf8(output));}
    catch{return json({ok:false,error:'Unexpected backend response'},502);}
    if(!result || typeof result.ok!=='boolean') return json({ok:false,error:'Unexpected backend response'},502);
    if(!result.ok) return json({ok:false,error:String(result.error||'Operation failed').replace(/[\r\n]/g,' ').slice(0,250)},400);
    return json({ok:true,value:result.value});
  } catch {
    // Never expose Google IDs, credentials or internal backend stack traces to visitors.
    return json({ok:false,error:'HRMIS gateway unavailable. Please retry.'},502);
  }
 }
};
