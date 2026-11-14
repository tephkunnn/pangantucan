/**
 * 2027 CBMS Pangantucan — OFFICIAL DEVELOPMENT
 * Durable D1 session primitives. NOT YET CONNECTED TO LOGIN / LOGOUT.
 *
 * Security contract:
 * - Call createOfficialSession ONLY after independent, fully verified authentication.
 * - Never create sessions through a public endpoint without verifying credentials.
 * - Validate current user role/status on the backend for every sensitive action.
 * - Do not log raw session tokens. Do not store user passwords in D1.
 * - Do not enable HRMIS_PORTAL_ENABLED or HRMIS_OFFICIAL_RPC_ENABLED for this stage.
 */

const SESSION_TTL_SECONDS = 2 * 60 * 60;
const SESSION_TOKEN_BYTES = 32;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function db_(env) {
  if (!env?.AUTH_DB || typeof env.AUTH_DB.prepare !== 'function')
    throw new Error('OFFICIAL AUTH_DB binding unavailable');
  return env.AUTH_DB;
}
function b64url_(bytes) {
  let raw = '';
  for (const value of bytes) raw += String.fromCharCode(value);
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
async function hashToken_(token) {
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return null;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}
function goodUserId_(userId) {
  return typeof userId === 'string' && userId.length > 0 && userId.length <= 256 &&
    /^[^\x00-\x1f\x7f]+$/.test(userId);
}

/** Read-only schema check: no applicant or personnel data is accessed. */
export async function officialSessionSchemaReady(env) {
  try {
    const db = db_(env);
    const row = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='auth_sessions'").first();
    if (row?.name !== 'auth_sessions') return false;
    const result = await db.prepare('PRAGMA table_info(auth_sessions)').all();
    if (!result?.success || !Array.isArray(result.results)) return false;
    const actual = new Map(result.results.map(r => [String(r.name), r]));
    const required = ['session_hash', 'user_id', 'issued_at', 'expires_at', 'last_seen_at', 'revoked_at'];
    return required.every(name => actual.has(name)) &&
      Number(actual.get('session_hash')?.pk) === 1;
  } catch (_) {
    return false; // Fail closed if unavailable or schema mismatch.
  }
}

/** INTERNAL ONLY. Called after secure authentication, never from a public route. */
export async function createOfficialSession(env, userId) {
  if (!goodUserId_(userId)) throw new Error('Invalid session subject');
  const bytes = crypto.getRandomValues(new Uint8Array(SESSION_TOKEN_BYTES));
  const token = b64url_(bytes);
  const hash = await hashToken_(token);
  const now = Math.floor(Date.now() / 1000);
  const expires = now + SESSION_TTL_SECONDS;
  const result = await db_(env).prepare(
    'INSERT INTO auth_sessions (session_hash, user_id, issued_at, expires_at, last_seen_at, revoked_at) VALUES (?, ?, ?, ?, NULL, NULL)'
  ).bind(hash, userId, now, expires).run();
  if (!result?.success) throw new Error('Session could not be stored');
  return { token, expiresAt: expires, ttlSeconds: SESSION_TTL_SECONDS };
}

/** INTERNAL ONLY. Looks up hash, not bearer token. */
export async function getOfficialSession(env, token) {
  const hash = await hashToken_(token);
  if (!hash) return null;
  const now = Math.floor(Date.now() / 1000);
  const row = await db_(env).prepare(
    'SELECT user_id, issued_at, expires_at FROM auth_sessions WHERE session_hash = ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1'
  ).bind(hash, now).first();
  if (!row) return null;
  return { userId: String(row.user_id), issuedAt: Number(row.issued_at), expiresAt: Number(row.expires_at) };
}

/** INTERNAL ONLY. Logout/revocation. */
export async function revokeOfficialSession(env, token) {
  const hash = await hashToken_(token);
  if (!hash) return false;
  const now = Math.floor(Date.now() / 1000);
  const result = await db_(env).prepare(
    'UPDATE auth_sessions SET revoked_at = ? WHERE session_hash = ? AND revoked_at IS NULL'
  ).bind(now, hash).run();
  return !!result?.success;
}

/** INTERNAL ONLY. On password reset, account disable or forced logout. */
export async function revokeOfficialUserSessions(env, userId) {
  if (!goodUserId_(userId)) throw new Error('Invalid session subject');
  const now = Math.floor(Date.now() / 1000);
  const result = await db_(env).prepare(
    'UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL'
  ).bind(now, userId).run();
  return !!result?.success;
}
