# ABDUL X TECH APIs (Private Mode for Abdul MD)

Private Node.js API server (`server.js`, no extra framework) locked down for **Abdul MD Bot** (**95 built-in endpoints** + custom External APIs).

## Security & Access
- **Owner Menu Password Login (`OWNER_MENU_PASSWORD`)** secures the Web Panel (`/`), API Keys Manager (`/#/keys`), and YouTube Cookies Manager (`/admin/yt-cookies`) via `HttpOnly; SameSite=Strict` session cookies + CSRF token (`POST /admin/api/auth/login`, `GET /admin/api/auth/me`, `POST /admin/api/auth/logout`) with 5-failure/15-minute IP lockout.
- **Bot / External API Access** strictly requires a valid API key (`x-api-key` header or `Authorization: Bearer <key>`; query-string keys are disabled unless `ALLOW_QUERY_KEY=1`) from either `DATA_DIR/api-keys.json` (managed in the UI) or `API_KEYS`. If no keys exist, unauthenticated `/api/*` calls return `503`.
- CORS is off by default; set `ALLOWED_ORIGINS` (comma list or `*`) to allow other browser origins.
- Both per-IP (`RATE_LIMIT`, default `300/min`) and per-key (`KEY_RATE_LIMIT`, default `60/min`, customizable per saved key) sliding-window rate limits are enforced.
- Public routes are `GET /health` (Railway healthcheck) and `/` (Owner Menu Password login screen). Unknown routes return `404`.
- SSRF protection (`safeUrl`/`safeOpts`) blocks private IPv4/IPv6 ranges, DNS rebinding, 6to4 (`2002::/16`), IPv4-compatible IPv6 (`::/96`), IPv4-mapped IPv6, Teredo, SIIT, and unsafe redirects.

## External APIs, AI Fallback & Merged YouTube Cookies (`/#/external` or `/admin/external`)
- Built into `public/index.html` under the **External APIs** tab (unlocked via `OWNER_MENU_PASSWORD`).
- **Automatic AI Fallback Chain (`Gemini → Groq → OpenRouter`)**: Configure keys (supports comma-separated multi-key rotation per provider), models, enable toggles, and drag/reorder priority. If Gemini fails or hits quota, requests automatically fall back to Groq, then OpenRouter across `aichat`, `gpt`, `gemini`, `openrouter`, `llama-3.3-70b-versatile`, `blackboxai`, `summarize`, `grammar`, and Vision OCR (`Gemini Vision → OpenRouter Vision`).
- **Custom Outside APIs + Built-in Provider Keys**: Add, edit, test, and delete custom external API endpoints (`/api/<name>` & `/api/ext/<name>`, SSRF-protected) and manage RemoveBG, Cobalt, Spotify, Tenor, Google Search, and GIStalk keys live without restarting.
- **Merged YouTube Cookies Manager**: Upload (`.txt` file, paste text, or Base64), check status/expiry, and delete YouTube cookies right inside the same tab.
- Persisted atomically to `DATA_DIR/external-apis.json` (`0600`) so all keys and custom APIs survive Railway redeploys.

## API Keys Manager (`/#/keys` or `/admin/api-keys`)
- Built right into `public/index.html` (accessible from the **API Keys** tab, header `🔑` button, Lock screen, or `/admin/api-keys`).
- Unlocked automatically once logged in with **`OWNER_MENU_PASSWORD`** (POST-only routes: `/admin/api/keys/list`, `/admin/api/keys/create`, `/admin/api/keys/update`, `/admin/api/keys/delete`, protected by `HttpOnly` cookie + CSRF token; programmatic `x-admin-key` also supported).
- **Create, Save, See, Copy, Edit, Rotate, Enable/Disable, Export JSON, and Delete** API keys with custom per-key rate limits, optional expiry dates, notes, and hit counters.
- Saved atomically to `DATA_DIR/api-keys.json` (`0600`) so keys survive Railway redeploys alongside any keys defined in `API_KEYS`.

## YouTube Cookies Uploader (`/admin/yt-cookies`)
- Shares the same **`OWNER_MENU_PASSWORD`** session login (auto-unlocked if already logged into `/`; never reuses `API_KEYS`; programmatic `x-admin-key` also supported).
- All admin cookie API routes are **POST-only** (`/admin/api/yt-cookies/status`, `/admin/api/yt-cookies/upload`, `/admin/api/yt-cookies/delete`) with a 512 KB upload limit and a 5-failure/15-minute IP lockout (`401` × 5, then `429`).
- Accepts Netscape `cookies.txt` file upload (`multipart/form-data`), pasted text, or base64.
- Saved to `DATA_DIR/yt-cookies.json` (`0600`) so cookies survive redeploys. Cookies are never logged or returned in any response; the admin page shows only loaded status, expiry date, and a Delete button.
- Wired via `ytdl.createAgent(...)` into `/api/ytdl`, `/api/ytmp3`, `/api/ytmp4`, `/api/ytinfo`, and `/api/yttranscript`.

## Phase 2 Endpoints (included in the 95 total)
- **`/api/ytinfo?url=<youtube_url>`** — YouTube video metadata (title, channel, duration, views, publish date, description, thumbnail, formats) using uploaded YT cookies.
- **`/api/whois?domain=<domain>`** — RDAP domain registration details (registrar, created/updated/expiry dates, status, nameservers, DNSSEC) with strict domain validation.
- **`/api/metaextract?url=<https_url>`** — OpenGraph, Twitter Card, and HTML metadata (`safeUrl`/`safeOpts`).
- **`/api/ocr?url=<image_url>`** — Extract text, detected language, and character count via Gemini Vision (`GEMINI_API_KEY`, max 5 MB, `safeUrl`/`safeOpts`).
- **`/api/sticker?url=<image_url>&pack=...&author=...`** — Convert an image URL into a 512×512 WebP WhatsApp sticker (`image/webp`) with optional EXIF pack/author via `sharp` (`safeUrl`/`safeOpts`).
- **`/api/webtext?url=<https_url>`** — Extract cleaned article text (`title`, `author`, `published_date`, `text` capped at 20,000 chars) via `cheerio` (`safeUrl`/`safeOpts`).
- **`/api/yttranscript?url=<youtube_url>&lang=en`** — YouTube captions as timestamped lines and plain text using `ytcookies.getAgent()`.
- **`/api/hadith?book=bukhari&number=1`** or **`/api/hadith?q=intentions&book=bukhari`** — Arabic text, English text, reference, and grade from free no-key `fawazahmed0/hadith-api` CDN (supports `bukhari`, `muslim`, `abudawud`, `tirmidhi`, `nasai`, `ibnmajah`, `malik`, `nawawi`, `qudsi`, `dehlawi`).

## Testing & Verification
```bash
npm test                                                       # Unit test: 7 wrong keys -> 401 x5 then 429 x2
npm run smoke                                                  # Syntax check all JS + local HTTP smoke test
API_URL=https://YOUR-API.up.railway.app API_KEY=... ADMIN_KEY=... bash scripts/smoke.sh
```
