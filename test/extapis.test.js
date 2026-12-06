'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'extapis-test-'));
process.env.DATA_DIR = tmpDir;
process.env.OWNER_MENU_PASSWORD = 'Owner-Test-StrongPass99!';
delete process.env.GEMINI_API_KEY;
delete process.env.GROQ_API_KEY;
delete process.env.OPENROUTER_API_KEY;

const h = require('../lib/h');
const extapis = require('../lib/extapis');

(async () => {
  // 1) Save Gemini + Groq + OpenRouter keys with default order Gemini -> Groq -> OpenRouter
  const snap = extapis.saveAiSettings({
    aiOrder: ['gemini', 'groq', 'openrouter'],
    ai: {
      gemini: { enabled: true, apiKey: 'gem-key-1,gem-key-2', model: 'gemini-2.5-flash' },
      groq: { enabled: true, apiKey: 'groq-key-1', model: 'openai/gpt-oss-120b' },
      openrouter: { enabled: true, apiKey: 'or-key-1', model: 'openrouter/auto' }
    }
  });
  assert.deepStrictEqual(snap.aiOrder, ['gemini', 'groq', 'openrouter']);
  assert.strictEqual(snap.ai.gemini.effectiveKeyCount, 2);
  assert.strictEqual(process.env.GEMINI_API_KEY, 'gem-key-1,gem-key-2');
  assert.strictEqual(process.env.GROQ_API_KEY, 'groq-key-1');
  assert.strictEqual(process.env.OPENROUTER_API_KEY, 'or-key-1');

  // 2) Mock axios.post to verify full fallback: Gemini fails -> Groq fails -> OpenRouter succeeds!
  const origPost = h.axios.post;
  const calls = [];
  try {
    h.axios.post = async (url) => {
      calls.push(url);
      if (url.includes('generativelanguage.googleapis.com')) {
        throw new Error('Gemini 429 quota exceeded');
      }
      if (url.includes('api.groq.com')) {
        throw new Error('Groq 503 service unavailable');
      }
      if (url.includes('openrouter.ai')) {
        return { data: { choices: [{ message: { content: 'Hello from OpenRouter fallback!' } }] } };
      }
      throw new Error('Unexpected URL: ' + url);
    };

    const res1 = await extapis.askAI({ prompt: 'Hi' });
    assert.strictEqual(res1.provider, 'openrouter');
    assert.strictEqual(res1.fallback_used, true);
    assert.strictEqual(res1.answer, 'Hello from OpenRouter fallback!');
    // Gemini had 2 keys -> 2 calls, Groq had 1 key -> 1 call, OpenRouter -> 1 call
    assert.strictEqual(calls.length, 4);
    assert.ok(calls[0].includes('generativelanguage.googleapis.com'));
    assert.ok(calls[1].includes('generativelanguage.googleapis.com'));
    assert.ok(calls[2].includes('api.groq.com'));
    assert.ok(calls[3].includes('openrouter.ai'));

    // 3) Mock Gemini fails -> Groq succeeds (stops before OpenRouter)
    calls.length = 0;
    h.axios.post = async (url) => {
      calls.push(url);
      if (url.includes('generativelanguage.googleapis.com')) throw new Error('Gemini down');
      if (url.includes('api.groq.com')) return { data: { choices: [{ message: { content: 'Groq rescued!' } }] } };
      throw new Error('Should not reach OpenRouter');
    };
    const res2 = await extapis.askAI({ prompt: 'Hi again' });
    assert.strictEqual(res2.provider, 'groq');
    assert.strictEqual(res2.fallback_used, true);
    assert.strictEqual(res2.answer, 'Groq rescued!');
    assert.strictEqual(calls.length, 3);
  } finally {
    h.axios.post = origPost;
  }

  // 4) Custom external API CRUD + SSRF block
  let ssrfBlocked = false;
  try {
    extapis.createCustomApi({ name: 'badlocal', url: 'http://127.0.0.1:8080/secret?q={q}' });
  } catch (e) {
    ssrfBlocked = e.status === 400;
  }
  assert.strictEqual(ssrfBlocked, true, 'Custom external API must reject private/localhost URLs');

  const c = extapis.createCustomApi({
    name: 'myext',
    title: 'My External API',
    url: 'https://api.example.com/search?q={q}',
    authType: 'header',
    authName: 'x-api-key',
    apiKey: 'secret-ext-123'
  });
  assert.strictEqual(c.name, 'myext');
  assert.ok(extapis.getCustomByName('myext'));

  const u = extapis.updateCustomApi({ id: c.id, title: 'Updated Ext', enabled: false });
  assert.strictEqual(u.title, 'Updated Ext');
  assert.strictEqual(extapis.getCustomByName('myext'), null);

  const delId = extapis.deleteCustomApi(c.id);
  assert.strictEqual(delId, c.id);

  // 5) Provider env keys save & clear
  extapis.saveProviderKeys({ REMOVEBG_API_KEY: 'rbg-test-key' });
  assert.strictEqual(process.env.REMOVEBG_API_KEY, 'rbg-test-key');
  extapis.saveProviderKeys({ REMOVEBG_API_KEY: '' });
  assert.strictEqual(process.env.REMOVEBG_API_KEY, undefined);

  console.log('PASS: extapis.test.js (Gemini -> Groq -> OpenRouter fallback, key rotation, SSRF block, custom API CRUD, provider keys)');
})().catch(err => {
  console.error('FAIL: extapis.test.js ->', err);
  process.exitCode = 1;
}).finally(() => {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
});
