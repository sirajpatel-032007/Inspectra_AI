const express = require('express'), dns = require('dns').promises, net = require('net');
const { chromium } = require('playwright');
const crypto = require('crypto'), fs = require('fs'), path = require('path');
const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// ---------- Authentication (email + password, scrypt hashing, signed session cookie) ----------
const DATA = path.join(__dirname, 'data'); fs.mkdirSync(DATA, { recursive: true });
const UF = path.join(DATA, 'users.json');
// Users are kept in Upstash Redis when its env vars are set (survives restarts on Render); otherwise in data/users.json.
const clean = v => String(v || '').trim().replace(/^["']|["']$/g, '').trim();
let RU = clean(process.env.UPSTASH_REDIS_REST_URL).replace(/\/+$/, ''); const RT = clean(process.env.UPSTASH_REDIS_REST_TOKEN);
if (RU && !/^https?:\/\//i.test(RU)) RU = 'https://' + RU;
const useRedis = !!(RU && RT);
const redis = async cmd => {
  const r = await fetch(RU, { method: 'POST', headers: { Authorization: 'Bearer ' + RT, 'content-type': 'application/json' }, body: JSON.stringify(cmd) });
  const j = await r.json().catch(() => ({})); if (!r.ok || j.error) throw new Error('Upstash ' + r.status + ': ' + (j.error || 'request failed')); return j.result;
};
const loadU = async () => {
  if (useRedis) return JSON.parse((await redis(['GET', 'sx_users'])) || '{}');
  try { return JSON.parse(fs.readFileSync(UF, 'utf8')); } catch { return {}; }
};
const saveU = async u => { if (useRedis) await redis(['SET', 'sx_users', JSON.stringify(u)]); else fs.writeFileSync(UF, JSON.stringify(u, null, 2)); };
const ah = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => { console.error('Storage error:', e.message); res.status(500).json({ error: 'Storage error. Please try again.' }); });
const SECRET = process.env.SESSION_SECRET || (() => {
  const f = path.join(DATA, 'secret.txt');
  try { return fs.readFileSync(f, 'utf8'); } catch { const k = crypto.randomBytes(32).toString('hex'); fs.writeFileSync(f, k); return k; }
})();
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const sign = p => { const b = Buffer.from(JSON.stringify(p)).toString('base64url'); return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); };
const getUser = req => {
  const m = /(?:^|; )sx_session=([^;]+)/.exec(req.headers.cookie || ''); if (!m) return null;
  const [b, sig] = m[1].split('.'); if (!b || !sig) return null;
  const ok = crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
  if (sig.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(ok))) return null;
  try { const p = JSON.parse(Buffer.from(b, 'base64url').toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
};
const setSession = (req, res, u) => res.setHeader('Set-Cookie',
  `sx_session=${sign({ email: u.email, name: u.name, exp: Date.now() + 7 * 864e5 })}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 86400}${req.secure ? '; Secure' : ''}`);
const requireAuth = (req, res, next) => getUser(req) ? next() : res.status(401).json({ error: 'Please log in' });
const fails = new Map();
const limited = k => { const f = fails.get(k); return f && f.n >= 5 && Date.now() - f.t < 600000; };
const addFail = k => { const f = fails.get(k); fails.set(k, { n: (f && Date.now() - f.t < 600000 ? f.n : 0) + 1, t: Date.now() }); };
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

app.post('/api/signup', ah(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60), email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (name.length < 2) return res.status(400).json({ error: 'Enter your name' });
  if (!EMAIL.test(email)) return res.status(400).json({ error: 'Enter a valid email address' });
  if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return res.status(400).json({ error: 'Password needs 8+ characters with letters and numbers' });
  const users = await loadU();
  if (users[email]) return res.status(409).json({ error: 'An account with this email already exists' });
  const salt = crypto.randomBytes(16).toString('hex');
  users[email] = { name, salt, hash: hashPw(pw, salt), created: new Date().toISOString() };
  await saveU(users); setSession(req, res, { email, name }); res.json({ ok: true });
}));
app.post('/api/login', ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || ''), key = req.ip + email;
  if (limited(key)) return res.status(429).json({ error: 'Too many attempts. Try again in 10 minutes.' });
  const u = (await loadU())[email];
  const good = u && crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
  if (!good) { addFail(key); return res.status(401).json({ error: 'Incorrect email or password' }); }
  fails.delete(key); setSession(req, res, { email, name: u.name }); res.json({ ok: true });
}));
app.post('/api/logout', (req, res) => { res.setHeader('Set-Cookie', 'sx_session=; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.get('/api/me', (req, res) => { const u = getUser(req); u ? res.json({ name: u.name, email: u.email }) : res.status(401).json({ error: 'Not logged in' }); });
app.get(['/', '/index.html'], (req, res) => getUser(req) ? res.sendFile(path.join(__dirname, 'public', 'index.html')) : res.redirect('/login.html'));
app.use(express.static('public', { index: false }));

const KEYS = [
  ['Google API key', /AIza[0-9A-Za-z_\-]{35}/g],
  ['OpenAI-style secret key', /sk-[A-Za-z0-9_\-]{20,}/g],
  ['AWS access key', /AKIA[0-9A-Z]{16}/g],
  ['GitHub token', /gh[pousr]_[A-Za-z0-9]{36}/g],
  ['Stripe live key', /sk_live_[0-9a-zA-Z]{20,}/g],
  ['Hardcoded secret', /(?:api[_-]?key|secret|token)["'\s:=]+["']([A-Za-z0-9_\-]{24,})["']/gi],
];
const HINTS = [
  [/CORS|Access-Control/i, 'CORS blocked: allow this origin on the API server or call the API through your own backend.'],
  [/is not defined/i, 'A variable/function is used before it exists. Check spelling, import/script order and that the script loaded.'],
  [/Cannot read properties|undefined|null/i, 'Code reads a property of undefined/null. Use value?.prop or wait until the data has loaded.'],
  [/Mixed Content/i, 'An http:// resource is loaded on an https:// page. Change the URL to https://.'],
  [/Failed to load resource|404/i, 'File or endpoint not found. Check the path/URL and that the file is deployed.'],
  [/401|403|Unauthorized|Forbidden/i, 'Access denied. Check the API key/token, its permissions and expiry.'],
  [/5\d\d/, 'Server-side error. Check the server logs for this endpoint.'],
  [/ERR_NAME_NOT_RESOLVED|ERR_CONNECTION/i, 'Host cannot be reached. Check the domain and that the service is running.'],
];
const hint = m => (HINTS.find(([r]) => r.test(m)) || [0, 'Open DevTools on this line/URL and inspect the stack trace.'])[1];
const BLOCK = /google-analytics|googletagmanager|doubleclick|facebook\.net|hotjar|adservice/;

// SSRF protection: block private/local addresses (set ALLOW_LOCAL=1 to scan your own localhost test page)
const isPrivate = ip => {
  if (net.isIPv6(ip)) return ip === '::' || /^(::1|fc|fd|fe80)/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
};
async function safeUrl(u) {
  u = u.trim();
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  const { hostname } = new URL(u);
  const addrs = await dns.lookup(hostname, { all: true });
  if (!process.env.ALLOW_LOCAL && addrs.some(a => isPrivate(a.address))) throw new Error('Private/local addresses are blocked');
  return u;
}

async function scanOnce(browser, url, shot) {
  let status = 0, links = [], perf = {}, chatbot = null;
  const found = new Map(), texts = [], jobs = [];
  const add = (type, sev, msg, fix) => {
    msg = String(msg).slice(0, 300);
    const k = type + msg.replace(/\?\S*/g, '').replace(/\d{6,}/g, '#');
    if (!found.has(k)) found.set(k, { type, sev, msg, fix: fix || hint(type + ' ' + msg) });
  };
  const ctx = await browser.newContext({ viewport: { width: 1366, height: 768 }, locale: 'en-US' });
  try {
    const page = await ctx.newPage();
    await page.route(BLOCK, r => r.fulfill({ status: 200, contentType: 'text/javascript', body: '' }));
    page.on('console', m => {
      if (m.type() === 'error') add('Console error', 'high', m.text());
      else if (m.type() === 'warning') add('Console warning', 'low', m.text());
    });
    page.on('pageerror', e => add('JavaScript exception', 'high', e.message));
    page.on('requestfailed', r => add('Network failure', 'high', `${r.url()} (${r.failure()?.errorText})`));
    page.on('response', r => {
      const s = r.status();
      if (s >= 400) add(`HTTP ${s}`, s >= 500 ? 'high' : 'medium', r.url());
      if (/javascript|json|html/.test(r.headers()['content-type'] || '')) jobs.push(r.text().then(t => texts.push(t)).catch(() => {}));
    });
    const t0 = Date.now();
    const resp = await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
    status = resp.status();
    const loadMs = Date.now() - t0;
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
    await page.waitForTimeout(2500);
    await Promise.all(jobs);

    links = (await page.$$eval('a[href]', n => n.map(a => a.href))).filter(l => /^https?:/i.test(l));
    perf = await page.evaluate(() => {
      const n = performance.getEntriesByType('navigation')[0] || {}, r = performance.getEntriesByType('resource'),
        f = performance.getEntriesByName('first-contentful-paint')[0];
      return { ttfb: Math.round(n.responseStart || 0), dcl: Math.round(n.domContentLoadedEventEnd || 0), load: Math.round(n.loadEventEnd || 0),
        fcp: Math.round(f ? f.startTime : 0), requests: r.length, kb: Math.round(r.reduce((x, y) => x + (y.transferSize || 0), 0) / 1024) };
    });
    const srcs = (await page.$$eval('script[src],iframe[src]', n => n.map(e => e.src))).join(' ');
    const BOTS = { Tidio: /tidio/, Intercom: /intercom/, Drift: /drift/, Crisp: /crisp\.chat/, 'Tawk.to': /tawk\.to/, Zendesk: /zopim|zendesk/, Botpress: /botpress/, Dialogflow: /dialogflow|df-messenger/, HubSpot: /hubspot/, Chatbase: /chatbase/ };
    chatbot = Object.keys(BOTS).find(k => BOTS[k].test(srcs)) || ((await page.$('[class*=chatbot i],[id*=chatbot i],[class*=chat-widget i]')) ? 'Generic chat widget' : null);
    if (perf.requests > 100) add('Performance', 'low', `${perf.requests} requests on one page`, 'Bundle files, use a CDN and lazy-load.');
    if (perf.kb > 3000) add('Performance', 'medium', `Page weight is ${perf.kb} KB`, 'Compress images (WebP), minify and code-split JS.');
    const h = resp.headers();
    for (const k of ['content-security-policy', 'strict-transport-security', 'x-content-type-options'])
      if (!h[k]) add('Missing security header', 'low', k, `Add the ${k} response header on your server.`);
    if (!(await page.title())) add('SEO', 'low', 'Page has no <title>', 'Add a descriptive <title> in <head>.');
    const noAlt = await page.$$eval('img:not([alt])', n => n.length);
    if (noAlt) add('Accessibility', 'low', `${noAlt} image(s) without alt text`, 'Add alt="..." to every <img>.');
    if (loadMs > 5000) add('Performance', 'medium', `Page took ${loadMs} ms to load`, 'Compress images, lazy-load assets, minify JS/CSS.');

    const blob = texts.join('\n');
    for (const [name, re] of KEYS)
      for (const m of new Set(blob.match(re) || [])) {
        const k = m.length > 12 ? m.slice(0, 6) + '...' + m.slice(-3) : m;
        add('Exposed API key', 'high', `${name} found in client-side code: ${k}`,
          'Never ship secrets to the browser. Revoke this key, create a new one and call the API from a backend using environment variables.');
      }
    const img = shot ? 'data:image/jpeg;base64,' + (await page.screenshot({ type: 'jpeg', quality: 60 })).toString('base64') : null;
    return { found, loadMs, img, status, links, perf, chatbot };
  } finally { await ctx.close(); }
}

const cat = t => /Console|JavaScript/.test(t) ? 'console' : /Network|HTTP/.test(t) ? 'network' : /security|API key/i.test(t) ? 'security' : /Performance/.test(t) ? 'performance' : /link/i.test(t) ? 'links' : 'bug';
async function checkLinks(list) {
  const out = []; let i = 0;
  const run = async () => {
    while (i < list.length) {
      const u = list[i++]; let s = 0;
      try {
        const ad = await dns.lookup(new URL(u).hostname, { all: true });
        if (!process.env.ALLOW_LOCAL && ad.some(x => isPrivate(x.address))) continue;
        const c = new AbortController(); const t = setTimeout(() => c.abort(), 8000);
        let r = await fetch(u, { method: 'HEAD', signal: c.signal, redirect: 'follow' });
        if (r.status >= 400) r = await fetch(u, { signal: c.signal, redirect: 'follow' });
        clearTimeout(t); s = r.status;
      } catch { s = 0; }
      out.push({ url: u, status: s });
    }
  };
  await Promise.all(Array.from({ length: 8 }, run));
  return out;
}
async function aiFix(url, issues) {
  const gk = process.env.GEMINI_API_KEY, ak = process.env.ANTHROPIC_API_KEY;
  if ((!gk && !ak) || !issues.length) return null;
  const prompt = `You are a senior web debugger. Site: ${url}. Issues:\n` +
    issues.slice(0, 12).map(i => `[${i.sev}] ${i.type}: ${i.msg}`).join('\n') +
    `\nReturn ONLY JSON: {"summary":"max 80 words on root causes","fixes":[{"issue":"short title","before":"buggy code","after":"fixed code"}]} for the 4 most important issues. If exact code is unknown, show the typical pattern.`;
  try {
    let t;
    if (gk) {
      const m = process.env.GEMINI_MODEL || 'gemini-3.8-flash';
      const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-goog-api-key': gk },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }], generationConfig: { temperature: 0, responseMimeType: 'application/json' } }),
      });
      const j = await r.json();
      if (!r.ok) return { error: j.error?.message || 'Gemini error ' + r.status };
      t = j.candidates?.[0]?.content?.parts?.[0]?.text || '';
    } else {
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': ak, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({ model: 'claude-sonnet-4-6', max_tokens: 1500, temperature: 0, messages: [{ role: 'user', content: prompt }] }),
      });
      const j = await r.json();
      if (!r.ok) return { error: j.error?.message || 'Claude error ' + r.status };
      t = j.content?.[0]?.text || '';
    }
    return JSON.parse(t.replace(/```json|```/g, '').trim());
  } catch (e) { return { error: e.message }; }
}

app.get('/api/health', (q, r) => r.json({ ai: !!(process.env.GEMINI_API_KEY || process.env.ANTHROPIC_API_KEY) }));
app.post('/api/scan', requireAuth, async (req, res) => {
  let url;
  try { url = await safeUrl(String(req.body.url || '')); } catch (e) { return res.status(400).json({ error: e.message || 'Invalid URL' }); }
  let browser, aborted = false;
  res.on('close', () => { if (!res.writableFinished) { aborted = true; if (browser) browser.close().catch(() => {}); } });
  try {
    browser = await chromium.launch({ args: ['--no-sandbox'] });
    const start = new URL(url), maxPages = Math.min(Math.max(+req.body.pages || 1, 1), 10);
    let a, b;
    if (process.env.LOW_MEMORY) { a = await scanOnce(browser, url, true); b = await scanOnce(browser, url, false); }
    else [a, b] = await Promise.all([scanOnce(browser, url, true), scanOnce(browser, url, false)]);
    const all = new Map();
    for (const [k, v] of a.found) all.set(k, { ...v, page: url, status: b.found.has(k) ? 'confirmed' : 'intermittent' });
    for (const [k, v] of b.found) if (!all.has(k)) all.set(k, { ...v, page: url, status: 'intermittent' });
    const pages = [{ url, status: a.status, loadMs: a.loadMs }], seen = new Set([start.href]), queue = [], links = new Set(a.links);
    const enqueue = ls => ls.forEach(l => { try { const u = new URL(l); u.hash = '';
      if (u.hostname === start.hostname && !/\.(pdf|jpe?g|png|gif|svg|zip|mp4)$/i.test(u.pathname) && !seen.has(u.href)) { seen.add(u.href); queue.push(u.href); } } catch {} });
    enqueue(a.links);
    while (pages.length < maxPages && queue.length && !aborted) {
      const u = queue.shift();
      try {
        const r = await scanOnce(browser, u, false);
        pages.push({ url: u, status: r.status, loadMs: r.loadMs });
        r.links.forEach(l => links.add(l)); enqueue(r.links);
        for (const [k, v] of r.found) if (!all.has(k)) all.set(k, { ...v, page: u, status: 'observed' });
      } catch { pages.push({ url: u, status: 0, loadMs: 0 }); }
    }
    const linkRes = await checkLinks([...links].slice(0, 60));
    for (const l of linkRes) if (l.status === 0 || l.status === 404 || l.status === 410 || l.status >= 500)
      all.set('link' + l.url, { type: 'Broken link', sev: 'medium', msg: `${l.url} (${l.status || 'no response'})`, fix: 'Update or remove this link.', page: url, status: 'confirmed' });
    const issues = [...all.values()].map(i => ({ ...i, cat: cat(i.type) }));
    const o = { high: 0, medium: 1, low: 2 };
    issues.sort((x, y) => o[x.sev] - o[y.sev]);
    let pen = 0;
    issues.forEach(i => pen += { high: 10, medium: 4, low: 1 }[i.sev] * (i.status === 'confirmed' ? 1 : 0.5));
    const score = Math.max(0, Math.round(100 - pen));
    const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
    const aiRes = await aiFix(url, issues.filter(i => i.status !== 'intermittent'));
    const ai = aiRes && !aiRes.error ? aiRes : null, aiError = aiRes?.error || null;
    res.json({ url, loadMs: a.loadMs, score, grade, shot: a.img, issues, ai, aiError, pages, links: linkRes, perf: a.perf, chatbot: a.chatbot, scannedAt: new Date().toISOString() });
  } catch (e) {
    res.status(500).json({ error: 'Could not open the site: ' + e.message.split('\n')[0] });
  } finally { if (browser) await browser.close(); }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Inspectra AI running on port ' + PORT + (useRedis ? ' (accounts: Redis)' : ' (accounts: local file)')));
if (useRedis) redis(['PING']).then(() => console.log('Redis connection OK')).catch(e => console.error('Redis connection FAILED:', e.message));