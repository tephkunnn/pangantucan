/**
 * OFFICIAL, LOCKED-ONLY Firebase identity verification.
 * This is NOT a session issuer, HRMIS login, role grant, or production authorization layer.
 * Never log JWTs, emails, passwords, refresh tokens, or auth headers.
 */
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let keyCache = null;
let keyCacheUntil = 0;
function b64urlBytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length > 6000) return null;
  try {
    const string = atob(value.replace(/-/g,'+').replace(/_/g,'/') + '='.repeat((4-value.length%4)%4));
    return Uint8Array.from(string, x => x.charCodeAt(0));
  } catch {return null;}
}
function parsePart(value) {
  const bytes=b64urlBytes(value);
  if(!bytes)return null;
  try {return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}
  catch{return null;}
}
function safeProject(env) {
  const project=env?.HRMIS_FIREBASE_PROJECT_ID;
  if(typeof project!=='string'||!/^[a-z][a-z0-9-]{5,29}$/.test(project)) return null;
  return project;
}
export function officialFirebaseConfigReady(env){
  return !!(safeProject(env) && typeof env?.HRMIS_FIREBASE_ADMIN_UID==='string'
    && /^[A-Za-z0-9_-]{5,128}$/.test(env.HRMIS_FIREBASE_ADMIN_UID));
}
async function keys_() {
  const now=Date.now();
  if(keyCache && now < keyCacheUntil) return keyCache;
  const response=await fetch(JWKS_URL, {signal:AbortSignal.timeout(7000)});
  if(!response.ok)throw new Error('firebase-public-keys-unavailable');
  const data=await response.json();
  if(!data || !Array.isArray(data.keys) || data.keys.length>20) throw new Error('firebase-key-format-invalid');
  const verified=data.keys.filter(x=>x && typeof x.kid==='string' && /^[A-Za-z0-9_-]{1,160}$/.test(x.kid)
    && x.kty==='RSA' && x.alg==='RS256' && x.use==='sig' && typeof x.n==='string'
    && /^[A-Za-z0-9_-]+$/.test(x.n) && x.n.length<=2000 && x.e==='AQAB');
  if(!verified.length)throw new Error('firebase-no-acceptable-keys');
  const cacheControl=response.headers.get('cache-control')||'';
  const match=cacheControl.match(/(?:^|[,\s])max-age=(\d+)/i);
  const seconds=match?Math.max(30,Math.min(3600,Number(match[1]))):120;
  keyCache=verified;
  keyCacheUntil=now+seconds*1000;
  return verified;
}
/** Verify Firebase signature and claims; return minimal non-secret status only. */
export async function verifyOfficialFirebaseAdminIdentity(token,env,{nowSeconds=Math.floor(Date.now()/1000)}={}) {
  if(!officialFirebaseConfigReady(env))return {ok:false,code:'not-configured'};
  if(typeof token!=='string'||token.length<150||token.length>8000)return {ok:false,code:'invalid-token'};
  const parts=token.split('.');
  if(parts.length!==3)return {ok:false,code:'invalid-token'};
  const header=parsePart(parts[0]);
  const claims=parsePart(parts[1]);
  const signature=b64urlBytes(parts[2]);
  if(!header || header.alg!=='RS256' || header.typ && header.typ!=='JWT' ||
     typeof header.kid!=='string' || !/^[A-Za-z0-9_-]{1,160}$/.test(header.kid) ||
     !claims || !signature || signature.length<200 || signature.length>512)
    return {ok:false,code:'invalid-token'};
  const project=safeProject(env);
  if(claims.aud!==project||claims.iss!=='https://securetoken.google.com/'+project||
     typeof claims.sub!=='string'||claims.sub.length<5||claims.sub.length>128||
     !/^[A-Za-z0-9_-]+$/.test(claims.sub) ||
     !Number.isInteger(claims.iat)||!Number.isInteger(claims.exp)||
     !Number.isInteger(claims.auth_time)||
     claims.iat>nowSeconds||claims.auth_time>nowSeconds||claims.exp<=nowSeconds||
     claims.exp<claims.iat||claims.exp-claims.iat>3700)
    return {ok:false,code:'invalid-token'};
  const keys=await keys_();
  const matched=keys.find(x=>x.kid===header.kid);
  if(!matched)return {ok:false,code:'unrecognized-signing-key'};
  const key=await crypto.subtle.importKey('jwk', {kty:'RSA', n:matched.n,e:matched.e,
    alg:'RS256',ext:true,key_ops:['verify']}, {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  const valid=await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature,
    new TextEncoder().encode(parts[0]+'.'+parts[1]));
  if(!valid)return {ok:false,code:'invalid-token'};
  // An authenticated Firebase user is NOT an HRMIS admin by default.
  if(claims.sub!==env.HRMIS_FIREBASE_ADMIN_UID)return {ok:false,code:'not-allowlisted'};
  const provider=claims.firebase?.sign_in_provider;
  if(provider!=='password')return {ok:false,code:'unsupported-provider'};
  // No session is created; email_verified is reported only to guide later requirements.
  // Additional verified claims are returned to the Worker only. Never serialize
  // them to the browser or logs. This is NOT, by itself, an authorization grant.
  const email=typeof claims.email==='string' ? claims.email.trim().toLowerCase() : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254)
    return {ok:false,code:'invalid-email'};
  return {ok:true,uidMatched:true,uid:claims.sub,email,
    authTime:claims.auth_time,emailVerified:claims.email_verified===true,
    recentlySignedIn:nowSeconds-claims.auth_time<=10*60};
}
