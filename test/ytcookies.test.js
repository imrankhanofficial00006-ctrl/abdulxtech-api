'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ytc-test-'));
process.env.DATA_DIR = tmpDir;
process.env.ADMIN_KEY = 'unit-test-admin-secret-key';
process.env.API_KEYS = 'unit-test-api-key-not-admin';

const ytcookies = require('../lib/ytcookies');

function mockCall({ method = 'POST', pathname = '/admin/api/yt-cookies/status', headers = {}, body = '{}', ip = '203.0.113.10' }) {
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

    ytcookies.handleAdminRoute(req, res, pathname, ip).catch(reject);
    process.nextTick(() => {
      if (body) req.emit('data', Buffer.from(body));
      req.emit('end');
    });
  });
}

(async () => {
  // 1) Send 7 wrong keys from the same IP: expect 401 x5, then 429 x2
  const ip = '198.51.100.77';
  const statuses = [];
  for (let i = 1; i <= 7; i++) {
    const r = await mockCall({
      headers: { 'x-admin-key': `wrong-key-${i}` },
      ip
    });
    statuses.push(r.status);
  }
  assert.deepStrictEqual(
    statuses,
    [401, 401, 401, 401, 401, 429, 429],
    `Expected [401,401,401,401,401,429,429], got ${JSON.stringify(statuses)}`
  );

  // Even the valid ADMIN_KEY must remain locked out (429) for the same locked IP
  const lockedValid = await mockCall({ headers: { 'x-admin-key': process.env.ADMIN_KEY }, ip });
  assert.strictEqual(lockedValid.status, 429, 'Locked IP should still receive 429 even with valid key');

  // 2) API_KEYS must NOT authenticate admin endpoints (401)
  const reuseApiKey = await mockCall({ headers: { 'x-admin-key': process.env.API_KEYS }, ip: '198.51.100.78' });
  assert.strictEqual(reuseApiKey.status, 401, 'API_KEYS must be rejected on admin cookie routes');

  // 3) GET must be rejected with 405
  const getReq = await mockCall({ method: 'GET', headers: { 'x-admin-key': process.env.ADMIN_KEY }, ip: '198.51.100.79' });
  assert.strictEqual(getReq.status, 405, 'GET must return 405 Method Not Allowed');

  // 4) Valid ADMIN_KEY on an unlocked IP succeeds (200) and never returns raw cookies
  const ok = await mockCall({ headers: { 'x-admin-key': process.env.ADMIN_KEY }, ip: '198.51.100.80' });
  assert.strictEqual(ok.status, 200, `Expected 200 for valid ADMIN_KEY, got ${ok.status}`);
  assert.strictEqual(ok.json.status, true);
  assert.strictEqual('cookies' in ok.json, false, 'Status response must never include cookies');

  // 5) JSON null / array / primitive payloads must return 400 (not 500)
  for (const badBody of ['null', '[]', '123']) {
    const r = await mockCall({ pathname: '/admin/api/yt-cookies/upload', headers: { 'x-admin-key': process.env.ADMIN_KEY }, body: badBody, ip: '198.51.100.81' });
    assert.strictEqual(r.status, 400, `Expected 400 for JSON body ${badBody}, got ${r.status}`);
  }

  // 6) Case-sensitive multipart boundary upload must succeed (200) and delete cleanly
  const boundary = '----WebKitFormBoundaryAbCd1234EfGh';
  const sampleCookie = '# Netscape HTTP Cookie File\n.youtube.com\tTRUE\t/\tTRUE\t1999999999\tVISITOR_INFO1_LIVE\ttest_val\n';
  const mpBody = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="cookies.txt"\r\nContent-Type: text/plain\r\n\r\n${sampleCookie}\r\n--${boundary}\r\nContent-Disposition: form-data; name="format"\r\n\r\ntext\r\n--${boundary}--\r\n`;
  const up = await mockCall({
    pathname: '/admin/api/yt-cookies/upload',
    headers: { 'x-admin-key': process.env.ADMIN_KEY, 'content-type': `multipart/form-data; boundary=${boundary}` },
    body: mpBody,
    ip: '198.51.100.82'
  });
  assert.strictEqual(up.status, 200, `Expected 200 for multipart upload, got ${up.status}: ${up.body}`);
  assert.strictEqual(up.json.loaded, true);
  const del = await mockCall({ pathname: '/admin/api/yt-cookies/delete', headers: { 'x-admin-key': process.env.ADMIN_KEY }, ip: '198.51.100.82' });
  assert.strictEqual(del.status, 200);
  assert.strictEqual(del.json.loaded, false);

  console.log('PASS: ytcookies.test.js (lockout, auth, GET 405, JSON validation, case-sensitive multipart upload & delete)');
})().catch(err => {
  console.error('FAIL: ytcookies.test.js ->', err);
  process.exitCode = 1;
}).finally(() => {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
});
