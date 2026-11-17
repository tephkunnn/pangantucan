/**
 * 2027 CBMS Pangantucan HRMIS — OFFICIAL DEVELOPMENT
 * INTERNAL password verifier storage (PBKDF2-HMAC-SHA256 via native Web Crypto).
 *
 * STEP 53 Applicant integration: credential enrollment only after backend email verification.
 * The Worker must NEVER call enrollOfficialCredential until user identity and
 * enrollment authorization have been independently verified by the OFFICIAL backend.
 * The signing/bridge secret and this password pepper MUST be different secrets.
 * Passwords, peppers, PBKDF2 verifiers, and hashes must never enter logs or browser responses.
 */

const KDF_VERSION = 'pbkdf2-sha256-v1';
// Keep the SQL CHECK-constrained algorithm column exact; store reset/version binding separately.
const BACKEND_TAG_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const KDF_ITERATIONS = 600_000;
const KDF_BYTES = 32;
const SALT_BYTES = 24;
// Applicant accounts: 6+ characters, no uppercase/numeric/special-character mandate.
// Administrative enrollment remains 12+ characters (independent policy).
const MIN_APPLICANT_PASSWORD_LENGTH = 6;
const MIN_ADMIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_BYTES = 1024;
const encoder = new TextEncoder();

function authDb_(env) {
  if (!env?.AUTH_DB || typeof env.AUTH_DB.prepare !== 'function') throw new Error('AUTH_DB unavailable');
  return env.AUTH_DB;
}
function pepper_(env) {
  const value = env?.HRMIS_AUTH_PEPPER;
  if (typeof value !== 'string' || value.length < 48)
    throw new Error('HRMIS_AUTH_PEPPER is not configured as a Worker Secret');
  return value;
}
function subject_(email) {
  if (typeof email !== 'string') throw new Error('Invalid OFFICIAL account subject');
  const s = email.trim().toLowerCase();
  if (s.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s))
    throw new Error('Invalid OFFICIAL account subject');
  return s;
}
function password_(value, minLength = MIN_APPLICANT_PASSWORD_LENGTH) {
  if (typeof value !== 'string' || value.length < minLength ||
      encoder.encode(value).length > MAX_PASSWORD_BYTES || /[\u0000-\u001f\u007f]/.test(value))
    throw new Error('Password does not meet the OFFICIAL security policy');
  return value;
}
function b64url_(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function decode64_(input, expectedLength) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]+$/.test(input)) return null;
  try {
    const b64 = input.replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    if (raw.length !== expectedLength) return null;
    return Uint8Array.from(raw, c => c.charCodeAt(0));
  } catch { return null; }
}
function equal32_(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) ||
      a.length !== KDF_BYTES || b.length !== KDF_BYTES) return false;
  // Fixed-length XOR comparison. Both operands are derived/decoded bytes.
  let difference = 0;
  for (let i = 0; i < KDF_BYTES; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}
// Workerd currently rejects PBKDF2 calls above 100,000 iterations.
// D1 has a CHECK constraint requiring iterations >= 600,000. This deployment
// has ZERO preexisting D1 credentials: the algorithm stored below therefore
// represents SIX domain-separated, SEQUENTIAL 100k PBKDF2-HMAC-SHA256 stages
// (600k combined derivation iterations), NOT one RFC 8018 PBKDF2 invocation.
// The construction is peppered and deterministic; do not silently change it
// after any real credentials have been created, or passwords will stop working.
// Review independently before handling unrestricted public registration.
const WORKER_PBKDF2_STAGE_ITERATIONS = 100_000;
const WORKER_PBKDF2_STAGES = 6;
if (KDF_ITERATIONS !== WORKER_PBKDF2_STAGE_ITERATIONS * WORKER_PBKDF2_STAGES)
  throw new Error('OFFICIAL KDF work factor mismatch');

async function derive_(password, pepper, salt, iterations) {
  if (iterations !== KDF_ITERATIONS || !(salt instanceof Uint8Array) || salt.length !== SALT_BYTES)
    throw new Error('Invalid OFFICIAL credential derivation parameters');
  // Password/pepper stays only inside the Worker. This is a chained KDF, not
  // a standard single-call 600k PBKDF2 output. Distinct salt per stage.
  let material = encoder.encode('pangantucan-hrmis-chained-pbkdf2-v2\u0000' + pepper + '\u0000' + password);
  for (let stage = 0; stage < WORKER_PBKDF2_STAGES; stage++) {
    const stageSalt = new Uint8Array(SALT_BYTES + 2);
    stageSalt.set(salt);
    stageSalt[SALT_BYTES] = stage;
    stageSalt[SALT_BYTES + 1] = WORKER_PBKDF2_STAGES;
    const key = await crypto.subtle.importKey('raw', material, {name:'PBKDF2'}, false, ['deriveBits']);
    material = new Uint8Array(await crypto.subtle.deriveBits(
      {name:'PBKDF2', salt:stageSalt, hash:'SHA-256', iterations:WORKER_PBKDF2_STAGE_ITERATIONS},
      key, KDF_BYTES * 8));
  }
  return material;
}

// Locked-mode only: real work factor test using dummy inputs. No passwords,
// hashes, account identifiers or secrets are read or returned.
export async function officialApplicantKdfSelfTest(env) {
  const pepperConfigured = typeof env?.HRMIS_AUTH_PEPPER === 'string' &&
    env.HRMIS_AUTH_PEPPER.length >= 48;
  const schemaReady = await officialCredentialSchemaReady(env);
  let workFactorReady = false;
  try {
    const testSalt = new Uint8Array(SALT_BYTES);
    testSalt.fill(0xA5);
    const result = await derive_('dummy-public-workfactor-check',
      'unrelated-dummy-pepper-not-a-real-secret-0123456789abcdef', testSalt, KDF_ITERATIONS);
    workFactorReady = result.length === KDF_BYTES;
  } catch { workFactorReady = false; }
  return {pepperConfigured, schemaReady, workFactorReady};
}

/** Read only: verifies schema; doesn't read accounts or change any records. */
export async function officialCredentialSchemaReady(env) {
  try {
    const db = authDb_(env);
    const row = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='auth_credentials'").first();
    if (row?.name !== 'auth_credentials') return false;
    const list = await db.prepare('PRAGMA table_info(auth_credentials)').all();
    if (!list?.success || !Array.isArray(list.results)) return false;
    const fields = new Map(list.results.map(r => [r.name, r]));
    return ['subject','algorithm','backend_tag','iterations','salt_b64url','verifier_b64url','created_at','updated_at','disabled_at']
      .every(key => fields.has(key)) && Number(fields.get('subject')?.pk) === 1;
  } catch { return false; }
}

/**
 * INTERNAL ONLY: call ONLY after proof of authorization from OFFICIAL Apps Script.
 * Not exported as a network handler, and never registered in /api/rpc.
 * Replaces the verifier for an existing identity after verified reset/migration;
 * revoke that user's existing sessions in the SAME trusted workflow.
 */
export async function enrollOfficialCredential(env, verifiedEmail, plaintextPassword, backendTag) {
  if (typeof backendTag !== 'string' || !BACKEND_TAG_PATTERN.test(backendTag))
    throw new Error('Applicant backend credential binding unavailable');
  const email = subject_(verifiedEmail);
  const password = password_(plaintextPassword);
  const pepper = pepper_(env);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const verifier = await derive_(password, pepper, salt, KDF_ITERATIONS);
  const now = Math.floor(Date.now()/1000);
  const result = await authDb_(env).prepare(`
    INSERT INTO auth_credentials (subject, algorithm, backend_tag, iterations, salt_b64url, verifier_b64url, created_at, updated_at, disabled_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
    ON CONFLICT(subject) DO UPDATE SET algorithm=excluded.algorithm,
      backend_tag=excluded.backend_tag, iterations=excluded.iterations, salt_b64url=excluded.salt_b64url,
      verifier_b64url=excluded.verifier_b64url, updated_at=excluded.updated_at,
      disabled_at=NULL
  `).bind(email, KDF_VERSION, backendTag, KDF_ITERATIONS, b64url_(salt), b64url_(verifier), now, now).run();
  if (!result?.success) throw new Error('Could not store OFFICIAL credential verifier');
  return { stored: true };  // no secret/hash/password in return
}

/**
 * INTERNAL ONLY: must be called after rate limiting and entrance challenge;
 * caller must still re-check user status/role with OFFICIAL Apps Script.
 * Does not create a session, cannot authorize a user on its own.
 */
export async function verifyOfficialCredential(env, suppliedEmail, plaintextPassword, expectedBackendTag) {
  let email;
  try { email = subject_(suppliedEmail); password_(plaintextPassword); }
  catch { return false; }
  const db = authDb_(env);
  const pepper = pepper_(env);
  const row = await db.prepare(
    'SELECT algorithm, backend_tag, iterations, salt_b64url, verifier_b64url, disabled_at FROM auth_credentials WHERE subject = ? LIMIT 1'
  ).bind(email).first();
  // Perform a real dummy KDF for unknown/disabled accounts to reduce timing leaks.
  const valid = row && typeof expectedBackendTag === 'string' &&
    BACKEND_TAG_PATTERN.test(expectedBackendTag) &&
    row.algorithm === KDF_VERSION && row.backend_tag === expectedBackendTag &&
    Number(row.iterations) === KDF_ITERATIONS &&
    row.disabled_at == null;
  const salt = valid ? decode64_(row.salt_b64url, SALT_BYTES) : null;
  const expected = valid ? decode64_(row.verifier_b64url, KDF_BYTES) : null;
  const actual = await derive_(plaintextPassword, pepper,
    salt || new Uint8Array(SALT_BYTES), KDF_ITERATIONS);
  return !!(valid && salt && expected && equal32_(expected, actual));
}

/** A non-secret, no-password native Web Crypto check. No database read/write. */
export async function officialNativeKdfKnownAnswer() {
  // PBKDF2-HMAC-SHA256 standard known-answer test, 1 iteration only.
  const key = await crypto.subtle.importKey('raw', encoder.encode('password'), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',
    salt:encoder.encode('salt'),iterations:1}, key, 256));
  const hex = Array.from(bits,b=>b.toString(16).padStart(2,'0')).join('');
  return hex === '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b';
}


/**
 * OFFICIAL ADMIN FIRST ENROLLMENT, verified by a short-lived ticket issued only
 * by the OFFICIAL Apps Script Editor. Single insertion: a replay CANNOT replace
 * an existing credential. Password is processed in the Worker only.
 * The caller must verify the signed admin ticket, origin, entrance cookie, and
 * fresh Turnstile token BEFORE calling this function.
 */
export async function enrollOfficialAdminCredentialOnce(env, verifiedAdminEmail, newPassword) {
  const email = subject_(verifiedAdminEmail);
  const password = password_(newPassword, MIN_ADMIN_PASSWORD_LENGTH);
  const pepper = pepper_(env);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const verifier = await derive_(password, pepper, salt, KDF_ITERATIONS);
  const now = Math.floor(Date.now() / 1000);
  const result = await authDb_(env).prepare(`
    INSERT OR IGNORE INTO auth_credentials
      (subject, algorithm, iterations, salt_b64url, verifier_b64url, created_at, updated_at, disabled_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
  `).bind(email, KDF_VERSION, KDF_ITERATIONS, b64url_(salt), b64url_(verifier), now, now).run();
  if (!result?.success) throw new Error('OFFICIAL credential enrollment unavailable');
  if (Number(result.meta?.changes) !== 1)
    return {created:false}; // Existing credentials are NEVER overwritten.
  return {created:true};
}

/** Returns only a version-binding tag, never a verifier or password hash. */
export async function officialApplicantCredentialTag(env, verifiedEmail) {
  const email=subject_(verifiedEmail);
  const row=await authDb_(env).prepare(
    'SELECT algorithm, backend_tag, disabled_at FROM auth_credentials WHERE subject = ? LIMIT 1'
  ).bind(email).first();
  if(!row || row.disabled_at != null || row.algorithm !== KDF_VERSION ||
     typeof row.backend_tag !== 'string') return null;
  return BACKEND_TAG_PATTERN.test(row.backend_tag) ? row.backend_tag : null;
}

/** Validate input without sending password to GAS or returning its value. */
export function validateOfficialApplicantPassword(value) { password_(value); return true; }
