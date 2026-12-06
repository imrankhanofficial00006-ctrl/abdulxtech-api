const { axios, need, fail, T } = require('../lib/h');
const extapis = require('../lib/extapis');

const chat = (name, title, desc, fn) => T(name, title, 'ai', desc, ['text'], async q => { need(q, 'text'); return fn(q.text, q); });

module.exports = [
  chat('gpt', 'Chat GPT', 'AI chat with automatic fallback (Gemini → Groq → OpenRouter).', t => extapis.askAI({ prompt: t })),
  chat('llama-3.3-70b-versatile', 'Llama 3.3 70B Chat', 'Llama 3.3 70B chat (auto-fallback across Groq, Gemini, OpenRouter).', t => extapis.askAI({ prompt: t, preferred: 'groq', useLlamaDefault: true })),
  chat('blackboxai', 'BlackboxAI Chat', 'Coding assistant chat (auto-fallback across Gemini, Groq, OpenRouter).', t => extapis.askAI({ prompt: t, system: 'You are a helpful expert coding assistant.', useLlamaDefault: true })),
  chat('gemini', 'Gemini Chat', 'Google Gemini chat (auto-fallback to Groq & OpenRouter if unavailable).', t => extapis.askAI({ prompt: t, preferred: 'gemini' })),
  T('openrouter', 'OpenRouter AI Chat', 'ai', 'OpenRouter chat (auto-fallback to Gemini & Groq if unavailable). Optional model param.', ['text', 'model'], async q => {
    need(q, 'text');
    return extapis.askAI({ prompt: q.text, preferred: 'openrouter', model: q.model || null });
  }),
  T('translate', 'Translate Text', 'ai', 'Translate text. to = language code (en, ur, hi...).', ['text', 'to'], async q => {
    need(q, 'text');
    const to = q.to || 'en';
    const d = (await axios.get('https://translate.googleapis.com/translate_a/single', { params: { client: 'gtx', sl: 'auto', tl: to, dt: 't', q: q.text }, timeout: 15000 })).data;
    if (!Array.isArray(d) || !Array.isArray(d[0])) fail('Translation failed', 502);
    return { from: d[2], to, text: d[0].map(x => x?.[0] || '').join('') };
  }),
  chat('summarize', 'AI Summarizer', 'Summarize long text (auto-fallback across Gemini, Groq, OpenRouter).', t => extapis.askAI({ prompt: t, system: 'Summarize the text in a few clear sentences. Reply in the same language as the text.', useLlamaDefault: true })),
  chat('grammar', 'AI Grammar Fix', 'Fix spelling and grammar (auto-fallback across Gemini, Groq, OpenRouter).', t => extapis.askAI({ prompt: t, system: 'Fix spelling and grammar. Return only the corrected text.', useLlamaDefault: true }))
];
