'use strict';
const crypto = require('crypto');

const COOKIE_NAME = 'abdul_owner_sid';
const SESSION_MS = 12 * 60 * 60 * 1000; // 12 hours
const MAX_SESSIONS = 200;
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const ADMIN_RATE_LIMIT = 60;
const WINDOW_MS = 60 * 1000;

const sessions = new Map();
const failMap = new Map();
let adminHits = new Map();
let adminWindowStart = Date.now();

const sha256 = s => crypto.createHash('sha256').update(String(s)).digest();

function getOwnerPassword() {
  return String(process.env.OWNER_MENU_PASSWORD || '').trim() || String(process.env.ADMIN_KEY || '').trim();
}

function getHeaderSecrets() {
  const out = [];
  const p = String(process.env.OWNER_MENU_PASSWORD || '').trim();
  const a = String(process.env.ADMIN_KEY || '').trim();
  if (p) out.push(p);
  if (a && a !== p) out.push(a);
  return out;
}

function isConfigured() {
  return getOwnerPassword().length > 0;
}

function verifyPassword(given) {
  const expected = getOwnerPassword();
  if (!expected || !given || typeof given !== 'string') return false;
  return crypto.timingSafeEqual(sha256(given), sha256(expected));
}

function verifyAdminHeader(req) {
  const secrets = getHeaderSecrets();
  if (!secrets.length) return { configured: false, ok: false };
  const hdr = req.headers || {};
  let given = '';
  if (hdr['x-admin-key']) {
    given = String(hdr['x-admin-key']).trim();
  } else if (/^Bearer\s+/i.test(String(hdr.authorization || ''))) {
    given = String(hdr.authorization).replace(/^Bearer\s+/i, '').trim();
  }
  if (!given) return { configured: true, ok: false };
  const gBuf = sha256(given);
  for (const s of secrets) {
    if (crypto.timingSafeEqual(gBuf, sha256(s))) return { configured: true, ok: true };
  }
  return { configured: true, ok: false };
}

function parseCookies(req) {
  const raw = String(req?.headers?.cookie || '');
  const out = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function pruneSessions() {
  const now = Date.now();
  for (const [sid, s] of sessions) {
    if (s.expiresAt <= now) sessions.delete(sid);
  }
  while (sessions.size > MAX_SESSIONS) {
    const oldest = sessions.keys().next().value;
    if (!oldest) break;
    sessions.delete(oldest);
  }
}

function createSession() {
  pruneSessions();
  const sid = crypto.randomBytes(24).toString('hex');
  const csrf = crypto.randomBytes(24).toString('hex');
  const now = Date.now();
  const session = { sid, csrf, createdAt: now, expiresAt: now + SESSION_MS };
  sessions.set(sid, session);
  return session;
}

function getSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies[COOKIE_NAME];
  if (!sid || !/^[a-f0-9]{48}$/.test(sid)) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  if (s.expiresAt <= Date.now()) {
    sessions.delete(sid);
    return null;
  }
  return s;
}

function destroySession(req) {
  const s = getSession(req);
  if (s) sessions.delete(s.sid);
}

function verifyCsrf(req, session) {
  if (!session) return false;
  const given = String(req?.headers?.['x-csrf-token'] || '').trim();
  if (!given) return false;
  return crypto.timingSafeEqual(sha256(given), sha256(session.csrf));
}

function isSecureReq(req) {
  const proto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https' || !!req?.socket?.encrypted;
}

function sessionCookieHeader(req, sid, maxAgeSec) {
  const parts = [
    `${COOKIE_NAME}=${sid}`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${maxAgeSec}`
  ];
  if (isSecureReq(req)) parts.push('Secure');
  return parts.join('; ');
}

function isLocked(ip) {
  const f = failMap.get(ip);
  if (!f) return false;
  if (f.until > Date.now()) return true;
  if (f.until) failMap.delete(ip);
  return false;
}

function recordFail(ip) {
  const now = Date.now();
  const f = failMap.get(ip) || { n: 0, until: 0 };
  if (f.until && f.until <= now) { f.n = 0; f.until = 0; }
  f.n++;
  if (f.n >= MAX_FAILS) f.until = now + LOCK_MS;
  failMap.set(ip, f);
  if (failMap.size > 2000) failMap.clear();
}

function clearFail(ip) {
  failMap.delete(ip);
}

function adminRateLimited(ip) {
  const now = Date.now();
  if (now - adminWindowStart >= WINDOW_MS) {
    adminHits = new Map();
    adminWindowStart = now;
  }
  if (adminHits.size > 5000 && !adminHits.has(ip)) adminHits.clear();
  const n = (adminHits.get(ip) || 0) + 1;
  adminHits.set(ip, n);
  return n > ADMIN_RATE_LIMIT;
}

function jsonReply(res, status, obj, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    const cl = Number(req.headers?.['content-length'] || 0);
    if (Number.isFinite(cl) && cl > maxBytes) {
      const e = new Error('Payload too large.');
      e.status = 413;
      return reject(e);
    }
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', chunk => {
      if (done) return;
      size += chunk.length;
      if (size > maxBytes) {
        done = true;
        const e = new Error('Payload too large.');
        e.status = 413;
        req.resume?.();
        return reject(e);
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const e = new Error('JSON payload must be an object.');
          e.status = 400;
          return reject(e);
        }
        resolve(parsed);
      } catch {
        const e = new Error('Invalid JSON payload.');
        e.status = 400;
        reject(e);
      }
    });
    req.on('error', () => {
      if (!done) {
        done = true;
        const e = new Error('Request stream error.');
        e.status = 400;
        reject(e);
      }
    });
  });
}

// Shared guard for POST-only /admin/api/* endpoints (accepts Owner Session Cookie + CSRF OR x-admin-key header)
function requireAdmin(req, res, ip) {
  if (req.method !== 'POST') {
    jsonReply(res, 405, { status: false, error: 'Method not allowed. Use POST.' }, { Allow: 'POST' });
    return null;
  }
  if (!isConfigured()) {
    jsonReply(res, 503, { status: false, error: 'OWNER_MENU_PASSWORD is not configured on the server.' });
    return null;
  }
  if (isLocked(ip)) {
    jsonReply(res, 429, { status: false, error: 'Too many invalid attempts. Try again in 15 minutes.' });
    return null;
  }
  if (adminRateLimited(ip)) {
    jsonReply(res, 429, { status: false, error: 'Rate limit exceeded for admin endpoints.' });
    return null;
  }

  // 1) Owner browser session cookie + CSRF token
  const session = getSession(req);
  if (session) {
    if (!verifyCsrf(req, session)) {
      jsonReply(res, 403, { status: false, error: 'Invalid or missing CSRF token. Refresh the page and try again.' });
      return null;
    }
    clearFail(ip);
    return { mode: 'session', session };
  }

  // 2) Programmatic header auth (x-admin-key or Bearer matching OWNER_MENU_PASSWORD / ADMIN_KEY)
  const hdrAuth = verifyAdminHeader(req);
  if (hdrAuth.ok) {
    clearFail(ip);
    return { mode: 'header', session: null };
  }

  recordFail(ip);
  jsonReply(res, 401, { status: false, error: 'Unauthorized. Please login with OWNER_MENU_PASSWORD.' });
  return null;
}

async function handleAuthRoute(req, res, pathname, ip) {
  if (pathname === '/admin/api/auth/me') {
    if (req.method !== 'GET' && req.method !== 'POST') {
      return jsonReply(res, 405, { status: false, error: 'Method not allowed.' }, { Allow: 'GET,POST' });
    }
    const session = getSession(req);
    return jsonReply(res, 200, {
      status: true,
      configured: isConfigured(),
      authenticated: Boolean(session),
      csrf: session ? session.csrf : null,
      expires_at: session ? new Date(session.expiresAt).toISOString() : null
    });
  }

  if (pathname === '/admin/api/auth/login') {
    if (req.method !== 'POST') {
      return jsonReply(res, 405, { status: false, error: 'Method not allowed. Use POST.' }, { Allow: 'POST' });
    }
    if (!isConfigured()) {
      return jsonReply(res, 503, { status: false, error: 'OWNER_MENU_PASSWORD is not configured on the server. Set OWNER_MENU_PASSWORD in Railway Variables.' });
    }
    if (isLocked(ip)) {
      return jsonReply(res, 429, { status: false, error: 'Too many invalid password attempts. Try again in 15 minutes.' });
    }
    if (adminRateLimited(ip)) {
      return jsonReply(res, 429, { status: false, error: 'Too many login requests. Please wait a minute.' });
    }

    let body;
    try {
      body = await readJsonBody(req, 4096);
    } catch (e) {
      return jsonReply(res, e.status || 400, { status: false, error: e.message || 'Invalid login request.' });
    }

    const password = typeof body.password === 'string' ? body.password.trim() : '';
    if (!password || !verifyPassword(password)) {
      recordFail(ip);
      return jsonReply(res, 401, { status: false, error: 'Invalid OWNER_MENU_PASSWORD.' });
    }

    clearFail(ip);
    const session = createSession();
    return jsonReply(
      res,
      200,
      {
        status: true,
        authenticated: true,
        csrf: session.csrf,
        expires_at: new Date(session.expiresAt).toISOString()
      },
      { 'Set-Cookie': sessionCookieHeader(req, session.sid, Math.floor(SESSION_MS / 1000)) }
    );
  }

  if (pathname === '/admin/api/auth/logout') {
    if (req.method !== 'POST') {
      return jsonReply(res, 405, { status: false, error: 'Method not allowed. Use POST.' }, { Allow: 'POST' });
    }
    const session = getSession(req);
    if (session && !verifyCsrf(req, session)) {
      return jsonReply(res, 403, { status: false, error: 'Invalid CSRF token.' });
    }
    destroySession(req);
    return jsonReply(
      res,
      200,
      { status: true, authenticated: false },
      { 'Set-Cookie': sessionCookieHeader(req, '', 0) }
    );
  }

  return jsonReply(res, 404, { status: false, error: 'Not found' });
}

module.exports = {
  COOKIE_NAME,
  SESSION_MS,
  isConfigured,
  getSession,
  verifyCsrf,
  requireAdmin,
  handleAuthRoute,
  jsonReply
};
