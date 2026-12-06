'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { axios, fail, safeUrl, safeOpts, UA } = require('./h');
const ownerauth = require('./ownerauth');

const DIR = process.env.DATA_DIR || process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, '..', 'data');
const FILE = path.join(DIR, 'external-apis.json');

const AI_PROVIDERS = ['gemini', 'groq', 'openrouter'];
const DEFAULT_ORDER = ['gemini', 'groq', 'openrouter'];
const MAX_CUSTOM = 100;
const MAX_BODY_BYTES = 64 * 1024;

const PROVIDER_ENV_KEYS = [
  'REMOVEBG_API_KEY',
  'PIXELAPI_KEY',
  'COBALT_API_URL',
  'COBALT_API_KEY',
  'SPOTIFY_CLIENT_ID',
  'SPOTIFY_CLIENT_SECRET',
  'TENOR_API_KEY',
  'GOOGLE_API_KEY',
  'GOOGLE_CX',
  'GISTALK_API'
];

// Capture original Railway/env values at module load so deleting a UI override restores the env fallback
const ORIG_ENV = {};
for (const k of [
  'GEMINI_API_KEY', 'GEMINI_MODEL', 'GEMINI_IMAGE_MODEL',
  'GROQ_API_KEY', 'GPT_MODEL', 'GROQ_LLAMA_MODEL',
  'OPENROUTER_API_KEY', 'OPENROUTER_MODEL', 'OPENROUTER_VISION_MODEL',
  ...PROVIDER_ENV_KEYS
]) {
  ORIG_ENV[k] = process.env[k];
}

let cache = null;

function defaultData() {
  return {
    version: 1,
    aiOrder: [...DEFAULT_ORDER],
    ai: {
      gemini: {
        enabled: true,
        apiKey: '',
        model: '',
        imageModel: ''
      },
      groq: {
        enabled: true,
        apiKey: '',
        model: '',
        llamaModel: ''
      },
      openrouter: {
        enabled: true,
        apiKey: '',
        model: '',
        visionModel: ''
      }
    },
    providers: {},
    custom: []
  };
}

function normalizeOrder(arr) {
  const seen = new Set();
  const out = [];
  if (Array.isArray(arr)) {
    for (const p of arr) {
      const k = String(p || '').trim().toLowerCase();
      if (AI_PROVIDERS.includes(k) && !seen.has(k)) {
        seen.add(k);
        out.push(k);
      }
    }
  }
  for (const p of DEFAULT_ORDER) {
    if (!seen.has(p)) {
      seen.add(p);
      out.push(p);
    }
  }
  return out;
}

function maskSecret(v) {
  const s = String(v || '').trim();
  if (!s) return '';
  if (s.length <= 8) return '••••' + s.slice(-2);
  if (s.length <= 16) return s.slice(0, 4) + '••••' + s.slice(-4);
  return s.slice(0, 8) + '••••••' + s.slice(-4);
}

function splitKeys(raw) {
  return String(raw || '')
    .split(/[\r\n,]+/)
    .map(s => s.trim())
    .filter(Boolean);
}

function extractUrlParams(urlTemplate) {
  const found = [];
  const seen = new Set();
  const re = /\{([a-zA-Z0-9_]+)\}/g;
  let m;
  while ((m = re.exec(String(urlTemplate || ''))) !== null) {
    const p = m[1];
    if (p === 'key' || seen.has(p)) continue;
    seen.add(p);
    found.push(p);
  }
  return found.length ? found : ['q'];
}

function normalizeCustom(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const name = String(raw.name || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (!name || name.length < 2 || name.length > 32) return null;
  const url = String(raw.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return null;
  const id = typeof raw.id === 'string' && /^ext_[a-f0-9]{12}$/.test(raw.id)
    ? raw.id
    : 'ext_' + crypto.randomBytes(6).toString('hex');
  const title = String(raw.title || name).trim().slice(0, 64) || name;
  const cat = String(raw.cat || 'external').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 24) || 'external';
  const desc = String(raw.desc || `External API: ${title}`).trim().slice(0, 200);
  const method = String(raw.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
  const authType = ['none', 'query', 'header', 'bearer'].includes(String(raw.authType || '').toLowerCase())
    ? String(raw.authType).toLowerCase()
    : 'none';
  const authName = String(raw.authName || (authType === 'header' ? 'x-api-key' : 'apikey')).trim().replace(/[^\w-]/g, '').slice(0, 48)
    || (authType === 'header' ? 'x-api-key' : 'apikey');
  const apiKey = String(raw.apiKey || '').trim().slice(0, 512);
  let headers = {};
  if (raw.headers && typeof raw.headers === 'object' && !Array.isArray(raw.headers)) {
    for (const [hk, hv] of Object.entries(raw.headers)) {
      const ck = String(hk || '').trim();
      if (!ck || /[\r\n:]/.test(ck) || ck.length > 64) continue;
      headers[ck] = String(hv ?? '').replace(/[\r\n]/g, '').slice(0, 500);
    }
  }
  const params = Array.isArray(raw.params) && raw.params.length
    ? raw.params.map(p => String(p || '').trim().replace(/[^a-zA-Z0-9_]/g, '')).filter(Boolean).slice(0, 10)
    : extractUrlParams(url);
  const enabled = raw.enabled !== false;
  const now = new Date().toISOString();
  const createdAt = raw.createdAt && Number.isFinite(Date.parse(String(raw.createdAt))) ? new Date(Date.parse(String(raw.createdAt))).toISOString() : now;
  const updatedAt = raw.updatedAt && Number.isFinite(Date.parse(String(raw.updatedAt))) ? new Date(Date.parse(String(raw.updatedAt))).toISOString() : createdAt;
  return { id, name, title, cat, desc, url, method, authType, authName, apiKey, headers, params, enabled, createdAt, updatedAt };
}

function load() {
  if (cache !== null) return cache;
  const base = defaultData();
  try {
    const raw = fs.readFileSync(FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      base.aiOrder = normalizeOrder(parsed.aiOrder);
      if (parsed.ai && typeof parsed.ai === 'object') {
        for (const p of AI_PROVIDERS) {
          const src = parsed.ai[p];
          if (src && typeof src === 'object') {
            base.ai[p] = {
              ...base.ai[p],
              enabled: src.enabled !== false,
              apiKey: String(src.apiKey || '').trim(),
              model: String(src.model || '').trim()
            };
            if (p === 'gemini') base.ai[p].imageModel = String(src.imageModel || '').trim();
            if (p === 'groq') base.ai[p].llamaModel = String(src.llamaModel || '').trim();
            if (p === 'openrouter') base.ai[p].visionModel = String(src.visionModel || '').trim();
          }
        }
      }
      if (parsed.providers && typeof parsed.providers === 'object') {
        for (const k of PROVIDER_ENV_KEYS) {
          if (typeof parsed.providers[k] === 'string' && parsed.providers[k].trim()) {
            base.providers[k] = parsed.providers[k].trim();
          }
        }
      }
      if (Array.isArray(parsed.custom)) {
        base.custom = parsed.custom.map(normalizeCustom).filter(Boolean);
      }
    }
  } catch {}
  cache = base;
  return cache;
}

function save() {
  const data = load();
  data.updatedAt = new Date().toISOString();
  fs.mkdirSync(DIR, { recursive: true });
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, FILE);
}

function setOrRestoreEnv(key, val) {
  const cleanVal = String(val || '').trim();
  if (cleanVal) {
    process.env[key] = cleanVal;
  } else if (ORIG_ENV[key] !== undefined && ORIG_ENV[key] !== '') {
    process.env[key] = ORIG_ENV[key];
  } else {
    delete process.env[key];
  }
}

function applyToEnv() {
  const d = load();
  setOrRestoreEnv('GEMINI_API_KEY', d.ai.gemini.apiKey);
  setOrRestoreEnv('GEMINI_MODEL', d.ai.gemini.model);
  setOrRestoreEnv('GEMINI_IMAGE_MODEL', d.ai.gemini.imageModel);

  setOrRestoreEnv('GROQ_API_KEY', d.ai.groq.apiKey);
  setOrRestoreEnv('GPT_MODEL', d.ai.groq.model);
  setOrRestoreEnv('GROQ_LLAMA_MODEL', d.ai.groq.llamaModel);

  setOrRestoreEnv('OPENROUTER_API_KEY', d.ai.openrouter.apiKey);
  setOrRestoreEnv('OPENROUTER_MODEL', d.ai.openrouter.model);
  setOrRestoreEnv('OPENROUTER_VISION_MODEL', d.ai.openrouter.visionModel);

  for (const k of PROVIDER_ENV_KEYS) {
    setOrRestoreEnv(k, d.providers[k]);
  }
}

// Apply saved external API keys on startup
applyToEnv();

function getProviderConfig(provider) {
  const d = load();
  const cfg = d.ai[provider] || {};
  if (provider === 'gemini') {
    const rawKey = cfg.apiKey || process.env.GEMINI_API_KEY || '';
    return {
      provider: 'gemini',
      enabled: cfg.enabled !== false,
      keys: splitKeys(rawKey),
      model: cfg.model || process.env.GEMINI_MODEL || 'gemini-2.5-flash',
      imageModel: cfg.imageModel || process.env.GEMINI_IMAGE_MODEL || 'gemini-2.5-flash-image'
    };
  }
  if (provider === 'groq') {
    const rawKey = cfg.apiKey || process.env.GROQ_API_KEY || '';
    return {
      provider: 'groq',
      enabled: cfg.enabled !== false,
      keys: splitKeys(rawKey),
      model: cfg.model || process.env.GPT_MODEL || 'openai/gpt-oss-120b',
      llamaModel: cfg.llamaModel || process.env.GROQ_LLAMA_MODEL || 'llama-3.3-70b-versatile'
    };
  }
  if (provider === 'openrouter') {
    const rawKey = cfg.apiKey || process.env.OPENROUTER_API_KEY || '';
    return {
      provider: 'openrouter',
      enabled: cfg.enabled !== false,
      keys: splitKeys(rawKey),
      model: cfg.model || process.env.OPENROUTER_MODEL || 'openrouter/auto',
      visionModel: cfg.visionModel || process.env.OPENROUTER_VISION_MODEL || 'google/gemini-2.0-flash-001'
    };
  }
  return null;
}

function getAiOrder() {
  return [...load().aiOrder];
}

function hasAnyAiKey() {
  return AI_PROVIDERS.some(p => {
    const c = getProviderConfig(p);
    return c && c.enabled && c.keys.length > 0;
  });
}

function extractAxiosError(e) {
  const d = e?.response?.data;
  if (d) {
    try {
      const obj = Buffer.isBuffer(d) ? JSON.parse(d.toString('utf8')) : d;
      const msg = obj?.error?.message || (typeof obj?.error === 'string' ? obj.error : '') || obj?.message;
      if (msg) return String(msg).slice(0, 180);
    } catch {}
  }
  return String(e?.message || e || 'Unknown error').slice(0, 180);
}

async function callGeminiOnce({ prompt, system, model, apiKey }) {
  const body = { contents: [{ parts: [{ text: prompt }] }] };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  const r = await axios.post(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
    body,
    { timeout: 60000 }
  );
  const parts = r.data?.candidates?.[0]?.content?.parts;
  if (!Array.isArray(parts) || !parts.length) {
    fail('Gemini returned no response (possibly blocked by safety filters)', 502);
  }
  return parts.map(p => p.text || '').join('');
}

async function callGroqOnce({ prompt, system, model, apiKey }) {
  const messages = [
    ...(system ? [{ role: 'system', content: system }] : []),
    { role: 'user', content: prompt }
  ];
  const r = await axios.post(
    'https://api.groq.com/openai/v1/chat/completions',
    { model, messages },
    { headers: { Authorization: 'Bearer ' + apiKey }, timeout: 60000 }
  );
  const answer = r.data?.choices?.[0]?.message?.content;
  if (answer === undefined || answer === null) fail('Groq returned no response', 502);
  return String(answer);
}

async function callOpenRouterOnce({ prompt, system, model, apiKey }) {
  const messages = [
    ...(system ? [{ role: 'system', content: system }] : []),
    { role: 'user', content: prompt }
  ];
  const r = await axios.post(
    'https://openrouter.ai/api/v1/chat/completions',
    { model, messages },
    {
      headers: {
        Authorization: 'Bearer ' + apiKey,
        'HTTP-Referer': 'https://abdul-x-tech-api.local',
        'X-Title': 'ABDUL X TECH API'
      },
      timeout: 60000
    }
  );
  const answer = r.data?.choices?.[0]?.message?.content;
  if (answer === undefined || answer === null) fail('OpenRouter returned no response', 502);
  return String(answer);
}

async function callProvider(provider, { prompt, system, modelOverride, useLlamaDefault = false }) {
  const cfg = getProviderConfig(provider);
  if (!cfg || !cfg.enabled) {
    const e = new Error(`${provider} is disabled`);
    e.skipped = true;
    throw e;
  }
  if (!cfg.keys.length) {
    const e = new Error(`${provider} API key not configured`);
    e.skipped = true;
    throw e;
  }

  let model;
  if (provider === 'gemini') model = modelOverride || cfg.model;
  else if (provider === 'groq') model = modelOverride || (useLlamaDefault ? cfg.llamaModel : cfg.model);
  else model = modelOverride || cfg.model;

  let lastErr = null;
  for (let i = 0; i < cfg.keys.length; i++) {
    const apiKey = cfg.keys[i];
    try {
      let answer;
      if (provider === 'gemini') answer = await callGeminiOnce({ prompt, system, model, apiKey });
      else if (provider === 'groq') answer = await callGroqOnce({ prompt, system, model, apiKey });
      else answer = await callOpenRouterOnce({ prompt, system, model, apiKey });
      return { provider, model, answer, keyIndex: i + 1 };
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error(`${provider} failed`);
}

// Unified AI Fallback Chain: tries providers in configured order (default: Gemini -> Groq -> OpenRouter)
async function askAI({ prompt, system, preferred = null, model = null, useLlamaDefault = false } = {}) {
  const baseOrder = getAiOrder();
  let order = baseOrder;
  if (preferred && AI_PROVIDERS.includes(preferred)) {
    order = [preferred, ...baseOrder.filter(p => p !== preferred)];
  }

  const configuredCount = order.filter(p => {
    const c = getProviderConfig(p);
    return c && c.enabled && c.keys.length > 0;
  }).length;

  if (configuredCount === 0) {
    fail('No AI API key configured. Open the External APIs tab and add Gemini, Groq, or OpenRouter API keys.', 501);
  }

  const tried = [];
  for (const p of order) {
    const c = getProviderConfig(p);
    if (!c || !c.enabled || !c.keys.length) continue;
    // Only apply an explicit model override to the preferred provider (if set), so fallback providers use their own valid model
    const modelOverride = (model && (!preferred || p === preferred)) ? model : null;
    try {
      const res = await callProvider(p, {
        prompt,
        system,
        modelOverride,
        useLlamaDefault: p === 'groq' && useLlamaDefault
      });
      return {
        provider: res.provider,
        model: res.model,
        answer: res.answer,
        fallback_used: tried.length > 0,
        tried: [...tried, { provider: p, ok: true, model: res.model }]
      };
    } catch (e) {
      tried.push({ provider: p, ok: false, error: extractAxiosError(e) });
    }
  }

  const summary = tried.map(t => `${t.provider}: ${t.error}`).join(' | ');
  fail(`All AI providers failed (${summary})`, 502);
}

// Vision OCR with automatic fallback: Gemini Vision (rotates keys) -> OpenRouter Vision
async function ocrImageWithFallback({ buf, mime }) {
  const prompt = 'Extract all visible text from this image accurately, preserving line breaks. Return strictly valid JSON with keys "text" (string, empty string if no text) and "language" (ISO name like "English", "Urdu", "Arabic", "Mixed", or "Unknown"). Do not include markdown fences or extra commentary.';
  const normMime = mime === 'image/jpg' ? 'image/jpeg' : mime;
  const b64 = buf.toString('base64');

  const gem = getProviderConfig('gemini');
  const orCfg = getProviderConfig('openrouter');
  const canGem = gem && gem.enabled && gem.keys.length > 0;
  const canOr = orCfg && orCfg.enabled && orCfg.keys.length > 0;

  if (!canGem && !canOr) {
    fail('Set GEMINI_API_KEY (or OPENROUTER_API_KEY) in External APIs tab or Railway Variables.', 501);
  }

  const errors = [];
  if (canGem) {
    for (const apiKey of gem.keys) {
      try {
        const r = await axios.post(
          `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(gem.model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
          {
            contents: [{ parts: [{ text: prompt }, { inline_data: { mime_type: normMime, data: b64 } }] }],
            generationConfig: { responseMimeType: 'application/json', temperature: 0 }
          },
          { timeout: 45000, maxContentLength: 2e6 }
        );
        const raw = (r.data?.candidates?.[0]?.content?.parts || []).map(p => p.text || '').join('').trim();
        if (raw) return { raw, provider: 'gemini', model: gem.model };
      } catch (e) {
        errors.push(`gemini: ${extractAxiosError(e)}`);
      }
    }
  }

  if (canOr) {
    for (const apiKey of orCfg.keys) {
      try {
        const r = await axios.post(
          'https://openrouter.ai/api/v1/chat/completions',
          {
            model: orCfg.visionModel,
            messages: [{
              role: 'user',
              content: [
                { type: 'text', text: prompt },
                { type: 'image_url', image_url: { url: `data:${normMime};base64,${b64}` } }
              ]
            }]
          },
          {
            headers: {
              Authorization: 'Bearer ' + apiKey,
              'HTTP-Referer': 'https://abdul-x-tech-api.local',
              'X-Title': 'ABDUL X TECH API'
            },
            timeout: 45000,
            maxContentLength: 2e6
          }
        );
        const raw = String(r.data?.choices?.[0]?.message?.content || '').trim();
        if (raw) return { raw, provider: 'openrouter', model: orCfg.visionModel };
      } catch (e) {
        errors.push(`openrouter: ${extractAxiosError(e)}`);
      }
    }
  }

  fail(`OCR failed across configured providers (${errors.join(' | ') || 'no output'})`, 502);
}

// ---- Custom External APIs Execution (SSRF-protected) ----
function validateCustomUrlTemplate(rawUrl) {
  const u = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(u)) {
    const e = new Error('URL must start with http:// or https://');
    e.status = 400;
    throw e;
  }
  const m = u.match(/^https?:\/\/([^/?#]+)/i);
  if (!m || /[{}]/.test(m[1])) {
    const e = new Error('Placeholders like {q} or {key} cannot be placed in the domain.');
    e.status = 400;
    throw e;
  }
  const sample = u.replace(/\{[a-zA-Z0-9_]+\}/g, 'sample');
  safeUrl(sample); // Validates scheme + blocks private/local hosts
  return u;
}

function getCustomByName(rawName) {
  const n = String(rawName || '').trim().toLowerCase().replace(/^ext\//, '');
  if (!n) return null;
  return load().custom.find(c => c.enabled && c.name === n) || null;
}

function getCustomToolDescriptors() {
  return load().custom.filter(c => c.enabled).map(c => ({
    name: c.name,
    title: c.title,
    cat: c.cat || 'external',
    desc: c.desc || `External API: ${c.title}`,
    params: c.params || ['q'],
    external: true,
    path: '/api/' + c.name
  }));
}

async function runCustomApi(rec, q = {}) {
  const params = rec.params || ['q'];
  let urlStr = rec.url;

  // Replace {param} placeholders in URL template
  urlStr = urlStr.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) => {
    if (k === 'key') return encodeURIComponent(rec.apiKey || '');
    const v = q[k] !== undefined && q[k] !== '' ? q[k] : (k === params[0] ? (q.q || q.text || q.url || '') : '');
    if (v === undefined || v === '') fail(`Parameter '${k}' is required`);
    return encodeURIComponent(String(v));
  });

  const urlObj = new URL(safeUrl(urlStr));
  const headers = { 'User-Agent': UA, ...(rec.headers || {}) };

  if (rec.apiKey) {
    if (rec.authType === 'bearer') {
      headers.Authorization = 'Bearer ' + rec.apiKey;
    } else if (rec.authType === 'header' && rec.authName) {
      headers[rec.authName] = rec.apiKey;
    } else if (rec.authType === 'query' && rec.authName && !rec.url.includes('{key}')) {
      urlObj.searchParams.set(rec.authName, rec.apiKey);
    }
  }

  // Forward extra query parameters not already substituted in template
  if (rec.method === 'GET') {
    for (const [k, v] of Object.entries(q || {})) {
      if (['format', 'apikey', 'api_key'].includes(k)) continue;
      if (rec.url.includes(`{${k}}`)) continue;
      if (v !== undefined && v !== '' && !urlObj.searchParams.has(k)) {
        urlObj.searchParams.set(k, String(v));
      }
    }
  }

  const reqOpts = {
    ...safeOpts,
    method: rec.method,
    url: safeUrl(urlObj.href),
    headers,
    responseType: 'arraybuffer',
    timeout: 25000,
    maxContentLength: 10 * 1024 * 1024,
    maxBodyLength: 10 * 1024 * 1024
  };
  if (rec.method === 'POST') {
    const bodyObj = {};
    for (const [k, v] of Object.entries(q || {})) {
      if (['format', 'apikey', 'api_key'].includes(k)) continue;
      bodyObj[k] = v;
    }
    reqOpts.data = bodyObj;
    if (!headers['Content-Type'] && !headers['content-type']) {
      headers['Content-Type'] = 'application/json';
    }
  }

  let res;
  try {
    res = await axios.request(reqOpts);
  } catch (e) {
    if (e.status) throw e;
    let msg = extractAxiosError(e);
    if (rec.apiKey) msg = msg.split(rec.apiKey).join('***');
    const code = e.response?.status;
    fail(`External API '${rec.name}' error (${msg})`, code >= 400 && code < 600 ? code : 502);
  }

  const ct = String(res.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const buf = Buffer.from(res.data);

  if (/^(image|audio|video)\//.test(ct) || ct === 'application/pdf' || ct === 'application/zip') {
    return { __bin: buf, type: ct };
  }
  const text = buf.toString('utf8');
  if (ct.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      return JSON.parse(text);
    } catch {}
  }
  return { text: rec.apiKey ? text.split(rec.apiKey).join('***') : text };
}

function makeCustomTool(rec) {
  return {
    name: rec.name,
    title: rec.title,
    cat: rec.cat || 'external',
    desc: rec.desc || `External API: ${rec.title}`,
    params: rec.params || ['q'],
    external: true,
    run: q => runCustomApi(rec, q)
  };
}

// ---- Admin Serialization & CRUD ----
function getAdminSnapshot() {
  const d = load();
  const aiView = {};
  for (const p of AI_PROVIDERS) {
    const eff = getProviderConfig(p);
    const saved = d.ai[p] || {};
    aiView[p] = {
      enabled: saved.enabled !== false,
      apiKey: saved.apiKey || '',
      hasEnvFallback: Boolean(ORIG_ENV[p === 'gemini' ? 'GEMINI_API_KEY' : p === 'groq' ? 'GROQ_API_KEY' : 'OPENROUTER_API_KEY']),
      effectiveKeyCount: eff.keys.length,
      masked: eff.keys.length ? eff.keys.map(maskSecret).join(', ') : '',
      model: saved.model || '',
      effectiveModel: eff.model,
      ...(p === 'gemini' ? { imageModel: saved.imageModel || '', effectiveImageModel: eff.imageModel } : {}),
      ...(p === 'groq' ? { llamaModel: saved.llamaModel || '', effectiveLlamaModel: eff.llamaModel } : {}),
      ...(p === 'openrouter' ? { visionModel: saved.visionModel || '', effectiveVisionModel: eff.visionModel } : {})
    };
  }

  const providersView = {};
  for (const k of PROVIDER_ENV_KEYS) {
    const savedVal = d.providers[k] || '';
    const effVal = process.env[k] || '';
    providersView[k] = {
      value: savedVal,
      masked: maskSecret(effVal),
      configured: Boolean(effVal),
      fromEnv: !savedVal && Boolean(ORIG_ENV[k])
    };
  }

  const customView = d.custom.map(c => ({
    ...c,
    maskedKey: maskSecret(c.apiKey)
  }));

  return {
    aiOrder: [...d.aiOrder],
    ai: aiView,
    providers: providersView,
    custom: customView
  };
}

function saveAiSettings(body = {}) {
  const d = load();
  if (Array.isArray(body.aiOrder)) {
    d.aiOrder = normalizeOrder(body.aiOrder);
  }
  if (body.ai && typeof body.ai === 'object') {
    for (const p of AI_PROVIDERS) {
      const inc = body.ai[p];
      if (!inc || typeof inc !== 'object') continue;
      if (inc.enabled !== undefined) d.ai[p].enabled = Boolean(inc.enabled);
      if (inc.apiKey !== undefined) {
        const val = String(inc.apiKey || '').trim();
        if (val.length > 4096) {
          const e = new Error(`${p} API key input is too long.`);
          e.status = 400;
          throw e;
        }
        d.ai[p].apiKey = val;
      }
      if (inc.model !== undefined) d.ai[p].model = String(inc.model || '').trim().slice(0, 120);
      if (p === 'gemini' && inc.imageModel !== undefined) {
        d.ai[p].imageModel = String(inc.imageModel || '').trim().slice(0, 120);
      }
      if (p === 'groq' && inc.llamaModel !== undefined) {
        d.ai[p].llamaModel = String(inc.llamaModel || '').trim().slice(0, 120);
      }
      if (p === 'openrouter' && inc.visionModel !== undefined) {
        d.ai[p].visionModel = String(inc.visionModel || '').trim().slice(0, 120);
      }
    }
  }
  save();
  applyToEnv();
  return getAdminSnapshot();
}

function saveProviderKeys(body = {}) {
  const d = load();
  const src = body.providers && typeof body.providers === 'object' ? body.providers : body;
  for (const k of PROVIDER_ENV_KEYS) {
    if (src[k] === undefined) continue;
    const val = String(src[k] || '').trim();
    if (val.length > 1024 || /[\r\n\0]/.test(val)) {
      const e = new Error(`Invalid value for ${k}`);
      e.status = 400;
      throw e;
    }
    if (val) d.providers[k] = val;
    else delete d.providers[k];
  }
  save();
  applyToEnv();
  return getAdminSnapshot();
}

function createCustomApi(body = {}) {
  const d = load();
  if (d.custom.length >= MAX_CUSTOM) {
    const e = new Error(`Maximum limit of ${MAX_CUSTOM} custom external APIs reached.`);
    e.status = 400;
    throw e;
  }
  const name = String(body.name || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(name)) {
    const e = new Error("Endpoint 'name' must be 2–32 chars (start with a letter; letters, numbers, _ or -).");
    e.status = 400;
    throw e;
  }
  if (['list', 'stats', 'compat', 'status-detail', 'health-check', 'requests', 'ext'].includes(name)) {
    const e = new Error(`Endpoint name '${name}' is reserved.`);
    e.status = 400;
    throw e;
  }
  if (d.custom.some(c => c.name === name)) {
    const e = new Error(`Custom external API '${name}' already exists.`);
    e.status = 409;
    throw e;
  }
  const url = validateCustomUrlTemplate(body.url);
  const rec = normalizeCustom({ ...body, name, url });
  if (!rec) {
    const e = new Error('Invalid custom API configuration.');
    e.status = 400;
    throw e;
  }
  d.custom.unshift(rec);
  save();
  return { ...rec, maskedKey: maskSecret(rec.apiKey) };
}

function updateCustomApi(body = {}) {
  const id = String(body.id || '').trim();
  if (!id) {
    const e = new Error("Parameter 'id' is required.");
    e.status = 400;
    throw e;
  }
  const d = load();
  const idx = d.custom.findIndex(c => c.id === id);
  if (idx === -1) {
    const e = new Error('Custom external API not found.');
    e.status = 404;
    throw e;
  }
  const cur = d.custom[idx];
  const nextName = body.name !== undefined
    ? String(body.name || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '')
    : cur.name;
  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(nextName)) {
    const e = new Error("Endpoint 'name' must be 2–32 chars (start with a letter; letters, numbers, _ or -).");
    e.status = 400;
    throw e;
  }
  if (d.custom.some(c => c.id !== id && c.name === nextName)) {
    const e = new Error(`Another custom external API already uses '${nextName}'.`);
    e.status = 409;
    throw e;
  }
  const nextUrl = body.url !== undefined ? validateCustomUrlTemplate(body.url) : cur.url;
  const merged = normalizeCustom({
    ...cur,
    ...body,
    id: cur.id,
    name: nextName,
    url: nextUrl,
    params: body.params !== undefined ? body.params : (body.url !== undefined ? extractUrlParams(nextUrl) : cur.params),
    createdAt: cur.createdAt,
    updatedAt: new Date().toISOString()
  });
  d.custom[idx] = merged;
  save();
  return { ...merged, maskedKey: maskSecret(merged.apiKey) };
}

function deleteCustomApi(id) {
  const cid = String(id || '').trim();
  if (!cid) {
    const e = new Error("Parameter 'id' is required.");
    e.status = 400;
    throw e;
  }
  const d = load();
  const idx = d.custom.findIndex(c => c.id === cid);
  if (idx === -1) {
    const e = new Error('Custom external API not found.');
    e.status = 404;
    throw e;
  }
  const [removed] = d.custom.splice(idx, 1);
  save();
  return removed.id;
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const cl = Number(req.headers?.['content-length'] || 0);
    if (Number.isFinite(cl) && cl > maxBytes) {
      const e = new Error(`Payload too large (max ${Math.round(maxBytes / 1024)} KB).`);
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
        const e = new Error(`Payload too large (max ${Math.round(maxBytes / 1024)} KB).`);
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

async function handleAdminRoute(req, res, pathname, ip) {
  const admin = ownerauth.requireAdmin(req, res, ip);
  if (!admin) return;

  try {
    const body = await readJsonBody(req);

    if (pathname === '/admin/api/external/get') {
      return ownerauth.jsonReply(res, 200, { status: true, ...getAdminSnapshot() });
    }
    if (pathname === '/admin/api/external/ai/save') {
      const snap = saveAiSettings(body);
      return ownerauth.jsonReply(res, 200, { status: true, ...snap });
    }
    if (pathname === '/admin/api/external/ai/test') {
      const target = String(body.provider || 'chain').toLowerCase();
      const prompt = String(body.prompt || 'Reply with only: OK').slice(0, 300);
      const t0 = Date.now();
      if (target === 'chain') {
        const out = await askAI({ prompt });
        return ownerauth.jsonReply(res, 200, {
          status: true,
          ms: Date.now() - t0,
          provider: out.provider,
          model: out.model,
          fallback_used: out.fallback_used,
          tried: out.tried,
          answer: String(out.answer || '').slice(0, 300)
        });
      }
      if (!AI_PROVIDERS.includes(target)) {
        return ownerauth.jsonReply(res, 400, { status: false, error: 'Invalid AI provider.' });
      }
      const out = await callProvider(target, { prompt });
      return ownerauth.jsonReply(res, 200, {
        status: true,
        ms: Date.now() - t0,
        provider: out.provider,
        model: out.model,
        keyIndex: out.keyIndex,
        answer: String(out.answer || '').slice(0, 300)
      });
    }
    if (pathname === '/admin/api/external/providers/save') {
      const snap = saveProviderKeys(body);
      return ownerauth.jsonReply(res, 200, { status: true, ...snap });
    }
    if (pathname === '/admin/api/external/custom/create') {
      const item = createCustomApi(body);
      return ownerauth.jsonReply(res, 201, { status: true, item });
    }
    if (pathname === '/admin/api/external/custom/update') {
      const item = updateCustomApi(body);
      return ownerauth.jsonReply(res, 200, { status: true, item });
    }
    if (pathname === '/admin/api/external/custom/delete') {
      const deleted_id = deleteCustomApi(body.id);
      return ownerauth.jsonReply(res, 200, { status: true, deleted_id });
    }
    if (pathname === '/admin/api/external/custom/test') {
      const id = String(body.id || '').trim();
      const rec = load().custom.find(c => c.id === id);
      if (!rec) return ownerauth.jsonReply(res, 404, { status: false, error: 'Custom external API not found.' });
      const t0 = Date.now();
      const q = (body.params && typeof body.params === 'object') ? body.params : { q: String(body.q || 'test') };
      const out = await runCustomApi(rec, q);
      const preview = out && out.__bin
        ? `Binary response (${out.type}, ${out.__bin.length} bytes)`
        : JSON.stringify(out, null, 2).slice(0, 800);
      return ownerauth.jsonReply(res, 200, { status: true, ms: Date.now() - t0, preview });
    }

    return ownerauth.jsonReply(res, 404, { status: false, error: 'Not found' });
  } catch (e) {
    const code = e.status >= 400 && e.status < 600 ? e.status : 500;
    const msg = e.status ? e.message : extractAxiosError(e);
    return ownerauth.jsonReply(res, code, { status: false, error: msg });
  }
}

module.exports = {
  AI_PROVIDERS,
  PROVIDER_ENV_KEYS,
  applyToEnv,
  getProviderConfig,
  getAiOrder,
  hasAnyAiKey,
  askAI,
  ocrImageWithFallback,
  getCustomByName,
  getCustomToolDescriptors,
  makeCustomTool,
  getAdminSnapshot,
  saveAiSettings,
  saveProviderKeys,
  createCustomApi,
  updateCustomApi,
  deleteCustomApi,
  handleAdminRoute
};
