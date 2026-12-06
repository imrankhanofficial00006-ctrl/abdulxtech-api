'use strict';
const assert = require('assert');
const { EventEmitter } = require('events');

process.env.OWNER_MENU_PASSWORD = 'Owner-Menu-StrongPass99!';
process.env.API_KEYS = 'unit-test-api-key-not-owner';
delete process.env.ADMIN_KEY;

const ownerauth = require('../lib/ownerauth');

function mockCall({ method = 'POST', pathname = '/admin/api/auth/login', headers = {}, body = '{}', ip = '203.0.113.50' }) {
  return new Promise((resolve, reject) => {
    const req = new EventEmitter();
    req.method = method;
    req.headers = { 'content-type': 'application/json', ...headers };
    req.socket = { encrypted: false };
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

    ownerauth.handleAuthRoute(req, res, pathname, ip).catch(reject);
    process.nextTick(() => {
      if (body) req.emit('data', Buffer.from(body));
      req.emit('end');
    });
  });
}

(async () => {
  // 1) Unauthenticated /me returns authenticated: false, configured: true
  const me0 = await mockCall({ method: 'GET', pathname: '/admin/api/auth/me', body: '' });
  assert.strictEqual(me0.status, 200);
  assert.strictEqual(me0.json.configured, true);
  assert.strictEqual(me0.json.authenticated, false);

  // 2) Lockout: 7 wrong passwords -> 401 x5 then 429 x2
  const badIp = '198.51.100.120';
  const codes = [];
  for (let i = 1; i <= 7; i++) {
    const r = await mockCall({ body: JSON.stringify({ password: `wrong-${i}` }), ip: badIp });
    codes.push(r.status);
  }
  assert.deepStrictEqual(codes, [401, 401, 401, 401, 401, 429, 429]);

  // 3) API_KEYS must NOT log in as owner password
  const apiTry = await mockCall({ body: JSON.stringify({ password: process.env.API_KEYS }), ip: '198.51.100.121' });
  assert.strictEqual(apiTry.status, 401);

  // 4) Valid OWNER_MENU_PASSWORD logs in, sets HttpOnly SameSite=Strict cookie + returns CSRF
  const ok = await mockCall({ body: JSON.stringify({ password: process.env.OWNER_MENU_PASSWORD }), ip: '198.51.100.122' });
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.json.authenticated, true);
  assert.ok(ok.json.csrf && ok.json.csrf.length >= 32);
  const setCookie = String(ok.headers['Set-Cookie'] || '');
  assert.ok(setCookie.includes('abdul_owner_sid='), 'Expected session cookie');
  assert.ok(setCookie.includes('HttpOnly'), 'Expected HttpOnly flag');
  assert.ok(setCookie.includes('SameSite=Strict'), 'Expected SameSite=Strict flag');
  const cookiePair = setCookie.split(';')[0];

  // 5) /me with session cookie returns authenticated: true
  const me1 = await mockCall({ method: 'GET', pathname: '/admin/api/auth/me', headers: { cookie: cookiePair }, body: '' });
  assert.strictEqual(me1.status, 200);
  assert.strictEqual(me1.json.authenticated, true);
  assert.strictEqual(me1.json.csrf, ok.json.csrf);

  // 6) requireAdmin rejects missing CSRF with 403, accepts valid cookie + CSRF
  let capStatus = 0;
  const fakeRes = { writeHead(c) { capStatus = c; }, end() {} };
  assert.strictEqual(ownerauth.requireAdmin({ method: 'POST', headers: { cookie: cookiePair } }, fakeRes, '198.51.100.122'), null);
  assert.strictEqual(capStatus, 403);
  const adminOk = ownerauth.requireAdmin({ method: 'POST', headers: { cookie: cookiePair, 'x-csrf-token': ok.json.csrf } }, fakeRes, '198.51.100.122');
  assert.ok(adminOk && adminOk.mode === 'session');

  // 7) Logout invalidates session
  const loBad = await mockCall({ pathname: '/admin/api/auth/logout', headers: { cookie: cookiePair }, ip: '198.51.100.122' });
  assert.strictEqual(loBad.status, 403);
  const loOk = await mockCall({ pathname: '/admin/api/auth/logout', headers: { cookie: cookiePair, 'x-csrf-token': ok.json.csrf }, ip: '198.51.100.122' });
  assert.strictEqual(loOk.status, 200);
  assert.strictEqual(loOk.json.authenticated, false);
  const me2 = await mockCall({ method: 'GET', pathname: '/admin/api/auth/me', headers: { cookie: cookiePair }, body: '' });
  assert.strictEqual(me2.json.authenticated, false);

  console.log('PASS: ownerauth.test.js (OWNER_MENU_PASSWORD login, lockout, API_KEYS rejected, HttpOnly cookie, CSRF, logout)');
})().catch(err => {
  console.error('FAIL: ownerauth.test.js ->', err);
  process.exit(1);
});
