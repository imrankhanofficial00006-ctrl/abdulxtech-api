const crypto = require('crypto');
const tools = require('../tools');
const compat = require('./compat');
const meta = require('./meta');
const apikeys = require('./apikeys');
const ownerauth = require('./ownerauth');
const extapis = require('./extapis');

const CREATOR = 'ABDUL X TECH';
const IP_LIMIT = Math.max(1, parseInt(process.env.RATE_LIMIT || '300', 10) || 300);
const KEY_LIMIT = Math.max(1, parseInt(process.env.KEY_RATE_LIMIT || '60', 10) || 60);
const WINDOW_MS = 60000;
const ALLOW_QUERY_KEY = String(process.env.ALLOW_QUERY_KEY || '') === '1';
const started = Date.now();
const stats = {};
let total = 0;

// Sliding-window (weighted two-bucket) rate limit. In-memory: resets on restart.
const ipHits = new Map();
const keyHits = new Map();

const saved = meta.load();
Object.assign(stats, saved.stats || {});
total = saved.total || 0;
meta.autosave(() => ({ stats, total }));

// API keys are validated via lib/apikeys.js (supports both process.env.API_KEYS and DATA_DIR/api-keys.json)

function hitLimit(map, bucket, limit) {
  const now = Date.now();
  const win = Math.floor(now / WINDOW_MS);
  const retryAfter = Math.max(1, Math.ceil(((win + 1) * WINDOW_MS - now) / 1000));
  if (map.size > 10000 && !map.has(bucket)) {
    for (const [k, v] of map) if (v.win < win - 1) map.delete(k);
    if (map.size > 10000) map.clear();
  }
  let e = map.get(bucket);
  if (!e) { e = { win, cur: 0, prev: 0 }; map.set(bucket, e); }
  if (e.win !== win) {
    e.prev = e.win === win - 1 ? e.cur : 0;
    e.cur = 0;
    e.win = win;
  }
  const weight = 1 - (now % WINDOW_MS) / WINDOW_MS;
  const used = e.prev * weight + e.cur;
  if (used + 1 > limit) return { blocked: true, limit, remaining: 0, retryAfter };
  e.cur++;
  return { blocked: false, limit, remaining: Math.max(0, Math.floor(limit - used - 1)), retryAfter };
}

const toText = (v, d = 0) => {
  if (v === null || v === undefined) return '';
  if (typeof v !== 'object') return String(v);
  const pad = '  '.repeat(d);
  if (Array.isArray(v)) return v.map((x, i) => typeof x === 'object' && x ? `${pad}${i + 1}.\n${toText(x, d + 1)}` : `${pad}- ${x}`).join('\n');
  return Object.entries(v).filter(([, x]) => x !== null && x !== undefined && x !== '').map(([k, x]) => typeof x === 'object' ? `${pad}*${k}*:\n${toText(x, d + 1)}` : `${pad}*${k}*: ${x}`).join('\n');
};

const J = (o, status = 200, extraHeaders = {}) => ({
  status,
  headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders },
  body: JSON.stringify(o)
});
const err = (msg, status, extraHeaders = {}) => J({ status: false, creator: CREATOR, error: msg }, status, extraHeaders);
const safeFilename = f => String(f || 'download').replace(/[\x00-\x1f\x7f"\\\/]+/g, '_').slice(0, 120) || 'download';

const bodyMsg = d => {
  try {
    if (Buffer.isBuffer(d) || d instanceof ArrayBuffer) d = JSON.parse(Buffer.from(d).toString('utf8'));
    return d?.errors?.[0]?.title || d?.error?.message || (typeof d?.error === 'string' ? d.error : '') || d?.message || '';
  } catch { return ''; }
};

function extractKey(hdr, q0) {
  if (hdr['x-api-key']) return { value: String(hdr['x-api-key']).trim(), from: 'header' };
  const auth = String(hdr.authorization || '');
  if (/^Bearer\s+/i.test(auth)) return { value: auth.replace(/^Bearer\s+/i, '').trim(), from: 'header' };
  // Query-string keys leak into proxy/access logs, so they are off unless ALLOW_QUERY_KEY=1 (legacy clients only).
  if (ALLOW_QUERY_KEY) {
    if (q0.apikey) return { value: String(q0.apikey).trim(), from: 'apikey' };
    if (q0.api_key) return { value: String(q0.api_key).trim(), from: 'api_key' };
    if (q0.key) return { value: String(q0.key).trim(), from: 'key' };
    if (q0.token) return { value: String(q0.token).trim(), from: 'token' };
  }
  return { value: '', from: '' };
}

async function handleInner(name, query, ip = '', opts = {}) {
  try { name = decodeURIComponent(String(name || '')).replace(/^\/+|\/+$/g, ''); }
  catch { return err('Malformed URL', 400); }

  const hdr = opts.headers || {};
  const q0 = { ...(query || {}) };
  const ext = extractKey(hdr, q0);
  const ownerSession = !ext.value ? ownerauth.getSession({ headers: hdr }) : null;

  // 1) Mandatory API key check for non-owner requests: refuse if neither API_KEYS nor saved keys exist
  if (!ownerSession && !apikeys.hasAnyKey()) {
    return err('API_KEYS is not configured on the server. Set API_KEYS or login with OWNER_MENU_PASSWORD to create a key.', 503);
  }

  // 2) Per-IP rate limit (always enforced)
  const ipBucket = ip || 'unknown';
  const ipRl = hitLimit(ipHits, ipBucket, IP_LIMIT);
  if (ipRl.blocked) {
    return err(`Rate limit exceeded (IP): max ${IP_LIMIT} requests per minute`, 429, {
      'Retry-After': String(ipRl.retryAfter),
      'X-RateLimit-Limit': String(ipRl.limit),
      'X-RateLimit-Remaining': '0'
    });
  }

  // 3) Auth: Owner Menu Password session cookie (for web dashboard) OR valid API key (for bots/clients)
  let auth;
  if (ownerSession) {
    auth = { ok: true, key: 'owner:' + ownerSession.sid, source: 'owner_session', rateLimit: IP_LIMIT };
  } else {
    auth = apikeys.authenticate(ext.value, KEY_LIMIT);
    if (!auth.ok) return err(auth.reason || 'Invalid or missing API key', 401);
  }

  delete q0.apikey;
  delete q0.api_key;
  if (ext.from === 'key') delete q0.key;
  if (ext.from === 'token') delete q0.token;

  // 4) Per-key rate limit (always enforced even when valid keys are used; supports per-key custom limits)
  const effKeyLimit = auth.rateLimit || KEY_LIMIT;
  const keyId = crypto.createHash('sha256').update(auth.key).digest('hex').slice(0, 16);
  const keyRl = hitLimit(keyHits, keyId, effKeyLimit);
  const rlHeaders = {
    'X-RateLimit-Limit': String(Math.min(ipRl.limit, keyRl.limit)),
    'X-RateLimit-Remaining': String(Math.min(ipRl.remaining, keyRl.remaining))
  };
  if (keyRl.blocked) {
    return err(`Rate limit exceeded (API key): max ${effKeyLimit} requests per minute`, 429, {
      'Retry-After': String(keyRl.retryAfter),
      'X-RateLimit-Limit': String(keyRl.limit),
      'X-RateLimit-Remaining': '0'
    });
  }

  // 5) Protected metadata & diagnostic routes
  if (name === '' || name === 'list') {
    const builtinList = tools.map(({ run, ...t }) => ({ ...t, path: '/api/' + t.name }));
    const builtinNames = new Set(tools.map(x => x.name));
    const customList = extapis.getCustomToolDescriptors().filter(c => !builtinNames.has(c.name));
    const allTools = [...builtinList, ...customList];
    return J({ status: true, creator: CREATOR, total: allTools.length, builtin_total: builtinList.length, custom_total: customList.length, key_required: true, tools: allTools }, 200, rlHeaders);
  }
  if (name === 'stats')
    return J({ status: true, creator: CREATOR, uptime_seconds: Math.round((Date.now() - started) / 1000), total_requests: total, per_tool: stats }, 200, rlHeaders);
  if (name === 'status-detail')
    return J({ status: true, creator: CREATOR, ...meta.statusDetail(tools) }, 200, rlHeaders);
  if (name === 'health-check')
    return J({ status: true, creator: CREATOR, ...(await meta.health(String(q0.force) === '1')) }, 200, rlHeaders);
  if (name === 'requests')
    return J({ status: true, creator: CREATOR, requests: meta.recent() }, 200, rlHeaders);
  if (name === 'compat')
    return J({ status: true, creator: CREATOR, total: tools.length, key_required: true, tools: tools.map(x => x.name), aliases: compat.table(tools), bridge: compat.BRIDGE }, 200, rlHeaders);

  // 6) Exact tool, custom external API, or strict compat lookup — never fall back to another tool on unknown routes
  let t = tools.find(x => x.name === name), preset = {};
  if (!t && name.startsWith('ext/')) {
    const c = extapis.getCustomByName(name.slice(4));
    if (c) t = extapis.makeCustomTool(c);
  }
  if (!t) {
    const r = compat.resolve(name, tools);
    if (r) { t = r.tool; preset = r.preset; }
  }
  if (!t && !name.includes('/')) {
    const c = extapis.getCustomByName(name);
    if (c) t = extapis.makeCustomTool(c);
  }
  if (!t) return err('Endpoint not found', 404, rlHeaders);

  total++;
  stats[t.name] = (stats[t.name] || 0) + 1;
  const q = compat.mapQuery(t, { ...preset, ...q0 });

  try {
    const out = await t.run(q);
    if (out && out.__redirect) {
      if (!/^https?:\/\/[\x21-\x7e]+$/.test(out.__redirect)) return err('Invalid redirect target', 400, rlHeaders);
      return { status: 302, headers: { Location: out.__redirect, ...rlHeaders }, body: '' };
    }
    if (out && out.__stream) {
      return {
        status: 200,
        stream: out.__stream,
        headers: {
          'Content-Type': out.type,
          ...(out.filename && { 'Content-Disposition': `attachment; filename="${safeFilename(out.filename)}"` }),
          ...rlHeaders
        }
      };
    }
    if (out && out.__bin) {
      if (opts.maxBytes && out.__bin.length > opts.maxBytes) return err('File is larger than this host allows. Use Railway for big files.', 413, rlHeaders);
      return {
        status: 200,
        body: out.__bin,
        headers: {
          'Content-Type': out.type,
          ...(out.filename && { 'Content-Disposition': `inline; filename="${safeFilename(out.filename)}"` }),
          ...rlHeaders
        }
      };
    }
    if (out && out.__json) return J({ status: true, success: true, creator: CREATOR, ...out.__json }, 200, rlHeaders);
    if (String(q0.format || '').toLowerCase() === 'text') {
      return { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...rlHeaders }, body: toText(out) };
    }
    return J({ status: true, success: true, creator: CREATOR, result: out }, 200, rlHeaders);
  } catch (e) {
    const c = e.status || e.cause?.status || e.response?.status || (/This host is not allowed/.test(e.message) ? 400 : 500);
    return err(bodyMsg(e.response?.data) || e.message || String(e), c >= 400 && c < 600 ? c : 500, rlHeaders);
  }
}

async function handle(name, query, ip = '', opts = {}) {
  const t0 = Date.now(), r = await handleInner(name, query, ip, opts);
  const n = String(name || '').replace(/^\/+|\/+$/g, '');
  if (n && !['list', 'stats', 'compat', 'status-detail', 'health-check', 'requests'].includes(n)) {
    meta.logReq(n, r.status, Date.now() - t0);
  }
  return r;
}

module.exports = { handle, CREATOR };
