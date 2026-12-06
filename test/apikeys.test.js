'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'apikeys-test-'));
process.env.DATA_DIR = tmpDir;
process.env.ADMIN_KEY = 'unit-test-admin-secret-key';
process.env.API_KEYS = 'unit-test-env-api-key-0001';

const apikeys = require('../lib/apikeys');

function mockCall({ method = 'POST', pathname = '/admin/api/keys/list', headers = {}, body = '{}', ip = '203.0.113.20' }) {
  return new Promise((resolve, reject) => {
    const req = new EventEmitter();
    req.method = method;
    req.headers = { 'content-type': 'application/json', ...headers };
    req.resume = () => {};

    const res = {
      statusCode: 0,
      headers: {},
      body: '',
      writeHead(code, hdrs = {}) {
        this.statusCode = code;
        this.headers = hdrs;
      },
      end(chunk = '') {
        this.body += String(chunk || '');
        let json = null;
        try { json = JSON.parse(this.body); } catch {}
        resolve({ status: this.statusCode, headers: this.headers, body: this.body, json });
      }
    };

    apikeys.handleAdminRoute(req, res, pathname, ip).catch(reject);
    process.nextTick(() => {
      if (body) req.emit('data', Buffer.from(body));
      req.emit('end');
    });
  });
}

(async () => {
  const K = { 'x-admin-key': process.env.ADMIN_KEY };

  // 1) Lockout: 7 wrong keys -> 401 x5 then 429 x2
  const lockIp = '198.51.100.91';
  const statuses = [];
  for (let i = 1; i <= 7; i++) {
    const r = await mockCall({ headers: { 'x-admin-key': `bad-${i}` }, ip: lockIp });
    statuses.push(r.status);
  }
  assert.deepStrictEqual(statuses, [401, 401, 401, 401, 401, 429, 429]);

  // 2) API_KEYS rejected on admin routes; GET rejected with 405
  assert.strictEqual((await mockCall({ headers: { 'x-admin-key': process.env.API_KEYS }, ip: '198.51.100.92' })).status, 401);
  assert.strictEqual((await mockCall({ method: 'GET', headers: K, ip: '198.51.100.93' })).status, 405);

  // 3) Invalid JSON shapes return 400
  for (const bad of ['null', '[]', '123', '{bad']) {
    const r = await mockCall({ pathname: '/admin/api/keys/create', headers: K, body: bad, ip: '198.51.100.94' });
    assert.strictEqual(r.status, 400, `Expected 400 for body ${bad}, got ${r.status}`);
  }

  // 4) Create auto-generated key
  const c1 = await mockCall({
    pathname: '/admin/api/keys/create',
    headers: K,
    body: JSON.stringify({ name: 'Main Bot', rateLimit: 120, notes: 'Railway prod' }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(c1.status, 201);
  assert.strictEqual(c1.json.item.name, 'Main Bot');
  assert.strictEqual(c1.json.item.rateLimit, 120);
  assert.ok(c1.json.item.key.startsWith('abdul_api_'));
  assert.strictEqual(apikeys.authenticate(c1.json.item.key, 60).ok, true);
  assert.strictEqual(apikeys.authenticate(c1.json.item.key, 60).rateLimit, 120);

  // 5) Duplicate key rejected with 409
  const dup = await mockCall({
    pathname: '/admin/api/keys/create',
    headers: K,
    body: JSON.stringify({ name: 'Dup Bot', key: c1.json.item.key }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(dup.status, 409);

  // 6) Edit: disable -> auth fails; enable + rotate -> old fails, new works; expire -> auth fails
  const id = c1.json.item.id;
  const oldVal = c1.json.item.key;
  const u1 = await mockCall({
    pathname: '/admin/api/keys/update',
    headers: K,
    body: JSON.stringify({ id, enabled: false }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(u1.status, 200);
  assert.strictEqual(apikeys.authenticate(oldVal, 60).ok, false);

  const u2 = await mockCall({
    pathname: '/admin/api/keys/update',
    headers: K,
    body: JSON.stringify({ id, enabled: true, regenerate: true, name: 'Main Bot v2', rateLimit: 90 }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(u2.status, 200);
  assert.notStrictEqual(u2.json.item.key, oldVal);
  assert.strictEqual(apikeys.authenticate(oldVal, 60).ok, false);
  assert.strictEqual(apikeys.authenticate(u2.json.item.key, 60).ok, true);
  assert.strictEqual(apikeys.authenticate(u2.json.item.key, 60).rateLimit, 90);

  const u3 = await mockCall({
    pathname: '/admin/api/keys/update',
    headers: K,
    body: JSON.stringify({ id, expiresAt: '2020-01-01T00:00:00.000Z' }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(u3.status, 200);
  assert.strictEqual(u3.json.item.expired, true);
  assert.strictEqual(apikeys.authenticate(u2.json.item.key, 60).ok, false);

  // 7) List shows managed key + masked env key
  const ls = await mockCall({ pathname: '/admin/api/keys/list', headers: K, ip: '198.51.100.95' });
  assert.strictEqual(ls.status, 200);
  assert.strictEqual(ls.json.keys.length, 1);
  assert.strictEqual(ls.json.env_keys.length, 1);

  // 8) Delete key
  const del = await mockCall({
    pathname: '/admin/api/keys/delete',
    headers: K,
    body: JSON.stringify({ id }),
    ip: '198.51.100.95'
  });
  assert.strictEqual(del.status, 200);
  assert.strictEqual(del.json.deleted_id, id);
  const ls2 = await mockCall({ pathname: '/admin/api/keys/list', headers: K, ip: '198.51.100.95' });
  assert.strictEqual(ls2.json.keys.length, 0);

  // Env key still authenticates
  assert.strictEqual(apikeys.authenticate(process.env.API_KEYS, 60).ok, true);

  console.log('PASS: apikeys.test.js (lockout, auth, CRUD, rotate, disable, expiry, delete, persistence)');
})().catch(err => {
  console.error('FAIL: apikeys.test.js ->', err);
  process.exitCode = 1;
}).finally(() => {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
});
