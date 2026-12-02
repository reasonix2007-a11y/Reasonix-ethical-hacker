// خادم عرض بسيط: node serve.mjs → يفتح الموقع على http://127.0.0.1:5500
import http from 'node:http';
import net from 'node:net';
import { readFile, writeFile, mkdir, rename, unlink } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { exec, execFileSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { AI_MODELS, AI_SYSTEM_PROMPT, VALID_AI_PROVIDERS, aiProviderCall, buildAgentMessages, maskKey } from './ai-agent.mjs';
import { CTF_SYSTEM_PROMPT, CTF_FILE_MAX_BYTES, CTF_MAX_STEPS_DEFAULT, CTF_MAX_STEPS_CAP, solveCtf, exportExperience, importExperience, experienceSize } from './ctf-agent.mjs';
import * as brainStore from './brain-store.mjs';
const ROOT = path.dirname(fileURLToPath(import.meta.url));
function loadLocalEnvironment() {
  if (process.env.NODE_ENV === 'production') return;
  try {
    for (const line of readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
      const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
      if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
    }
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
}
loadLocalEnvironment();
function configureWslApiHosts() {
  if (process.platform !== 'win32' || process.env.NODE_ENV === 'production') return;
  const configuredApis = ['REASONIX_SQLMAP_API_URL', 'REASONIX_ZAP_API_URL'].filter(key => process.env[key]);
  if (!configuredApis.length) return;
  try {
    const distro = String(process.env.REASONIX_WSL_DISTRO || 'Ubuntu').trim() || 'Ubuntu';
    const output = execFileSync('wsl.exe', [
      '--distribution', distro, '--user', 'root', '--exec', 'hostname', '-I',
    ], { encoding: 'utf8', timeout: 15000, windowsHide: true });
    const host = output.trim().split(/\s+/u).find(value =>
      /^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/u.test(value));
    if (!host) return;
    process.env.REASONIX_WSL_API_HOST = host;
    for (const key of configuredApis) {
      const url = new URL(process.env[key]);
      if (['localhost', '127.0.0.1', '::1'].includes(url.hostname.replace(/^\[|\]$/gu, '').toLowerCase())) {
        url.hostname = host;
        process.env[key] = url.href;
      }
    }
  } catch (error) {
    console.warn('Optional WSL API host discovery failed:', error.message);
  }
}
configureWslApiHosts();
const rawDataKey = process.env.REASONIX_DATA_KEY || '';
if (!/^[a-f0-9]{64}$/i.test(rawDataKey)) throw new Error('Set REASONIX_DATA_KEY to a private 32-byte hex key before starting the server.');
const DATA_ENCRYPTION_KEY = Buffer.from(rawDataKey, 'hex');
const TENANT_ID_VALUE = String(process.env.REASONIX_TENANT_ID || (process.env.NODE_ENV === 'production' ? '' : 'local-development')).trim().toLowerCase();
const TENANT_ID = /^[a-z0-9][a-z0-9-]{0,59}$/.test(TENANT_ID_VALUE) ? TENANT_ID_VALUE : '';
const TRUSTED_PROXY_IPS = new Set(String(process.env.REASONIX_TRUSTED_PROXY_IPS || '').split(',').map(value => value.trim()).filter(value => net.isIP(value)));
const PORT = Number(process.env.PORT) || 5500;
let scanPort = Number(process.env.REASONIX_SCAN_PORT) || 17777;
const IS_PRODUCTION = process.env.NODE_ENV === 'production' ||
  (Boolean(process.env.PORT) && process.env.NODE_ENV !== 'development');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
const DATA_DIR = process.env.REASONIX_DATA_DIR ? path.resolve(process.env.REASONIX_DATA_DIR) : path.join(ROOT, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
// Persisted CTF experience memory: the agent learns which technique wins per
// challenge fingerprint and reuses it. Loaded at boot, saved (debounced) after jobs.
const CTF_MEMORY_FILE = path.join(DATA_DIR, 'ctf-memory.json');
let ctfMemorySaveTimer = null;
// المخ يُحمَّل/يُحفَظ عبر brain-store: Postgres على Railway (DATABASE_URL)،
// أو ملف JSON محلياً. فيتراكم التعلّم ويبقى عبر عمليات إعادة النشر.
async function loadCtfMemory() {
  try { const brain = await brainStore.loadBrain(); if (brain) importExperience(brain); }
  catch (error) { console.warn('CTF memory load skipped:', error.message); }
}
function saveCtfMemorySoon() {
  if (ctfMemorySaveTimer) return;
  ctfMemorySaveTimer = setTimeout(async () => {
    ctfMemorySaveTimer = null;
    try { await brainStore.saveBrain(exportExperience()); }
    catch (error) { console.warn('CTF memory save failed:', error.message); }
  }, 3000);
}
// Public, cumulative "challenges solved" counter — shown on the landing page.
const CTF_STATS_FILE = path.join(DATA_DIR, 'ctf-stats.json');
let ctfSolvedTotal = 0;
let ctfStatsSaveTimer = null;
async function loadCtfStats() {
  try { const s = JSON.parse(await readFile(CTF_STATS_FILE, 'utf8')); if (Number.isFinite(s?.solved)) ctfSolvedTotal = Math.max(0, Math.floor(s.solved)); }
  catch (error) { if (error.code !== 'ENOENT') console.warn('CTF stats load skipped:', error.message); }
}
function bumpCtfSolved() {
  ctfSolvedTotal++;
  if (ctfStatsSaveTimer) return;
  ctfStatsSaveTimer = setTimeout(async () => {
    ctfStatsSaveTimer = null;
    try { await mkdir(DATA_DIR, { recursive: true }); await writeFile(CTF_STATS_FILE, JSON.stringify({ solved: ctfSolvedTotal }), { mode: 0o600 }); }
    catch (error) { console.warn('CTF stats save failed:', error.message); }
  }, 2000);
}
const sessions = new Map();
const ctfJobs = new Map();            // jobId -> { email, status, steps, solved, flag, reason, startedAt, finishedAt }
const CTF_JOB_TTL_MS = 30 * 60_000;
const CTF_MAX_ACTIVE_PER_USER = 2;
function cleanupCtfJobs() {
  const now = Date.now();
  for (const [id, job] of ctfJobs) {
    const age = now - (job.finishedAt || job.startedAt || now);
    if (job.status !== 'running' && age > CTF_JOB_TTL_MS) ctfJobs.delete(id);
  }
  if (ctfJobs.size > 500) { // hard cap: drop the oldest finished jobs
    const finished = [...ctfJobs.entries()].filter(([, j]) => j.status !== 'running')
      .sort((a, b) => (a[1].finishedAt || 0) - (b[1].finishedAt || 0));
    for (const [id] of finished.slice(0, ctfJobs.size - 500)) ctfJobs.delete(id);
  }
}
// Resolve which provider + key to use for an account. An account's own key wins;
// otherwise the server-wide AI_API_KEY is used with REASONIX_AI_PROVIDER (so a
// central key works no matter what the account's provider default is).
function resolveAiCredentials(user) {
  const ownKey = user?.aiApiKey || '';
  if (ownKey) {
    const provider = VALID_AI_PROVIDERS.includes(user.aiProvider) ? user.aiProvider : 'openai';
    return { provider, apiKey: ownKey, usingServerKey: false };
  }
  const serverProvider = String(process.env.REASONIX_AI_PROVIDER || '').toLowerCase();
  const provider = VALID_AI_PROVIDERS.includes(serverProvider) ? serverProvider
    : (VALID_AI_PROVIDERS.includes(user?.aiProvider) ? user.aiProvider : 'openai');
  const apiKey = process.env.AI_API_KEY || '';
  return { provider, apiKey, usingServerKey: Boolean(apiKey) };
}
const authAttempts = new Map();
const scannerAttempts = new Map();
const scanStartQueues = new Map();
let activeFileUploads = 0;
const MAX_CONCURRENT_FILE_UPLOADS = 2;
const scrypt = promisify(scryptCallback);
let userMutationQueue = Promise.resolve();
const MAX_ACCOUNT_SCAN_SITES = 4;
const USER_STORE_AAD = Buffer.from('reasonix-user-store-v1');
const PAYMENT_REQUIRED = process.env.REASONIX_PAYMENT_REQUIRED === 'true';
const SUBSCRIPTION_PRICE = process.env.REASONIX_SUBSCRIPTION_PRICE || '';
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
  'X-DNS-Prefetch-Control': 'off',
  'Origin-Agent-Cluster': '?1',
  ...(IS_PRODUCTION ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}),
};
function contentSecurityPolicy(nonce) {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' https://cdn.tailwindcss.com`,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-src 'none'",
    "frame-ancestors 'none'",
    ...(IS_PRODUCTION ? ['upgrade-insecure-requests'] : []),
  ].join('; ');
}

async function readUsers() {
  try {
    const raw = await readFile(USERS_FILE, 'utf8');
    const store = JSON.parse(raw);
    if (Array.isArray(store)) return store;
    if (!store || store.version !== 1 || store.algorithm !== 'aes-256-gcm' || typeof store.iv !== 'string' || typeof store.tag !== 'string' || typeof store.ciphertext !== 'string')
      throw new Error('Unsupported encrypted account store format.');
    const decipher = createDecipheriv('aes-256-gcm', DATA_ENCRYPTION_KEY, Buffer.from(store.iv, 'base64'));
    decipher.setAAD(USER_STORE_AAD);
    decipher.setAuthTag(Buffer.from(store.tag, 'base64'));
    const plaintext = Buffer.concat([decipher.update(Buffer.from(store.ciphertext, 'base64')), decipher.final()]).toString('utf8');
    const users = JSON.parse(plaintext);
    if (!Array.isArray(users)) throw new Error('Encrypted account store does not contain an account list.');
    return users;
  }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
}
function mutateUsers(operation) {
  const queued = userMutationQueue.then(operation);
  userMutationQueue = queued.catch(() => {});
  return queued;
}
async function writeUsers(users) {
  await mkdir(DATA_DIR, { recursive: true });
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', DATA_ENCRYPTION_KEY, iv);
  cipher.setAAD(USER_STORE_AAD);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(users), 'utf8'), cipher.final()]);
  const store = JSON.stringify({ version: 1, algorithm: 'aes-256-gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') });
  const temporary = `${USERS_FILE}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    await writeFile(temporary, store, { flag: 'wx', mode: 0o600 });
    await rename(temporary, USERS_FILE);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}
async function initializeEncryptedUserStore() {
  try {
    const raw = await readFile(USERS_FILE, 'utf8');
    const existing = JSON.parse(raw);
    if (Array.isArray(existing)) await writeUsers(existing);
    else await readUsers();
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
}
function saveNewUser(user) {
  return mutateUsers(async () => {
    const users = await readUsers();
    if (users.some(item => item.email === user.email)) return false;
    users.push(user);
    await writeUsers(users);
    return true;
  });
}
function accountSiteKeys(user) {
  return [...new Set((Array.isArray(user?.scanSites) ? user.scanSites : [])
    .filter(site => typeof site === 'string' && site.length <= 253)
    .map(site => site.toLowerCase().replace(/\.$/, '').replace(/^www\./, '')))]
    .filter(Boolean).slice(0, MAX_ACCOUNT_SCAN_SITES);
}
function accountUsage(user) { return { scanSitesUsed: accountSiteKeys(user).length, scanSiteLimit: MAX_ACCOUNT_SCAN_SITES }; }
function siteKeyFromTarget(target) {
  if (typeof target !== 'string' || target.length > 2048) return null;
  try {
    const url = new URL(/^https?:\/\//i.test(target.trim()) ? target.trim() : `https://${target.trim()}`);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    return url.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '') || null;
  } catch { return null; }
}
async function reserveAccountSite(email, siteKey) {
  return mutateUsers(async () => {
    const users = await readUsers();
    const user = users.find(item => item.email === email);
    if (!user) return { allowed: false, code: 'account-not-found', used: 0 };
    const sites = accountSiteKeys(user);
    if (sites.includes(siteKey)) return { allowed: true, added: false, used: sites.length };
    if (sites.length >= MAX_ACCOUNT_SCAN_SITES) return { allowed: false, code: 'site-limit-reached', used: sites.length };
    sites.push(siteKey);
    user.scanSites = sites;
    await writeUsers(users);
    return { allowed: true, added: true, used: sites.length };
  });
}
async function releaseAccountSite(email, siteKey) {
  return mutateUsers(async () => {
    const users = await readUsers();
    const user = users.find(item => item.email === email);
    if (!user || !Array.isArray(user.scanSites)) return;
    user.scanSites = accountSiteKeys(user).filter(site => site !== siteKey);
    await writeUsers(users);
  });
}
function serializeScanStart(email, operation) {
  const previous = scanStartQueues.get(email) || Promise.resolve();
  const current = previous.then(operation, operation);
  const settled = current.then(() => undefined, () => undefined);
  scanStartQueues.set(email, settled);
  return current.finally(() => { if (scanStartQueues.get(email) === settled) scanStartQueues.delete(email); });
}
function registrationFailure(error) {
  if (error?.code === 'ENOSPC') return 'مساحة تخزين الخادم ممتلئة؛ لم يتم إنشاء الحساب.';
  if (['EACCES', 'EPERM', 'EROFS'].includes(error?.code)) return 'الخادم لا يملك صلاحية حفظ الحسابات؛ لم يتم إنشاء الحساب.';
  if (error instanceof SyntaxError) return 'تعذر قراءة بيانات الحسابات على الخادم؛ لم يتم إنشاء الحساب. أبلغ الدعم بهذه الرسالة.';
  return 'حدث خطأ أثناء حفظ الحساب على الخادم؛ لم يتم إنشاء الحساب. حاول مرة أخرى بعد قليل.';
}
function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...headers });
  res.end(JSON.stringify(body));
}
function hasSameOrigin(req) {
  if (req.headers['sec-fetch-site'] === 'cross-site') return false;
  const suppliedOrigin = req.headers.origin || req.headers.referer;
  const host = String(req.headers.host || '').toLowerCase();
  if (!suppliedOrigin || !host) return false;
  try {
    const origin = new URL(suppliedOrigin);
    return ['http:', 'https:'].includes(origin.protocol) && origin.host.toLowerCase() === host;
  } catch { return false; }
}
async function readBody(req, limit = 16_384) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > limit) {
      req.resume();
      throw new Error('Request too large');
    }
    chunks.push(chunk);
  }
  const input = bytes ? JSON.parse(Buffer.concat(chunks, bytes).toString('utf8')) : {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new SyntaxError('Expected a JSON object');
  return input;
}
function hasJsonContentType(req) {
  return req.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() === 'application/json';
}
function sessionUser(req) {
  const cookie = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('reasonix_session='));
  const token = cookie?.slice('reasonix_session='.length);
  const stored = token && sessions.get(token);
  if (!stored) return null;
  if (stored.expiresAt <= Date.now()) { sessions.delete(token); return null; }
  return { token, email: stored.email };
}
async function authRoute(req, res, pathname) {
  if (req.method === 'GET' && pathname === '/api/auth/config') {
    return sendJson(res, 200, { paymentRequired: PAYMENT_REQUIRED, price: SUBSCRIPTION_PRICE, paymentReady: false });
  }
  if (req.method === 'GET' && pathname === '/api/auth/me') {
    const session = sessionUser(req);
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    const user = (await readUsers()).find(item => item.email === session.email);
    if (PAYMENT_REQUIRED && !user?.paidAt) return sendJson(res, 402, { error: 'الاشتراك غير مدفوع أو لم يتم تأكيد الدفع.' });
    return user ? sendJson(res, 200, { user: { name: user.name, email: user.email, ...accountUsage(user) } }) : sendJson(res, 401, { error: 'الجلسة غير صالحة.' });
  }
  if (req.method === 'POST' && ['/api/auth/signup', '/api/auth/login', '/api/auth/logout'].includes(pathname) &&
      !hasJsonContentType(req))
    return sendJson(res, 415, { error: 'نوع بيانات الطلب غير مدعوم.' });
  if (req.method === 'POST' && pathname === '/api/auth/signup') {
    if (!allowAuthAttempt(req)) return sendJson(res, 429, { error: 'محاولات كثيرة. انتظر قليلًا ثم أعد المحاولة.' });
    const input = await readBody(req);
    const name = typeof input.name === 'string' ? input.name.trim().slice(0, 100) : '';
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (name.length < 2 || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8 || password.length > 256)
      return sendJson(res, 400, { error: 'تحقق من الاسم والبريد وكلمة المرور (8 أحرف على الأقل).' });
    if (PAYMENT_REQUIRED) return sendJson(res, 503, { error: SUBSCRIPTION_PRICE ? 'الدفع مطلوب، لكن بوابة الدفع غير مفعّلة بعد. لم يتم إنشاء الحساب.' : 'التسجيل المدفوع غير متاح حتى يتم تحديد سعر الاشتراك وربط بوابة الدفع. لم يتم إنشاء الحساب.' });
    let saved;
    try {
      const salt = randomBytes(16).toString('hex');
      const passwordHash = (await scrypt(password, salt, 64)).toString('hex');
      saved = await saveNewUser({ name, email, salt, passwordHash, scanSites: [], createdAt: new Date().toISOString() });
    } catch (error) {
      console.error('signup failed:', error);
      return sendJson(res, 503, { code: 'signup-save-failed', error: registrationFailure(error) });
    }
    if (!saved) return sendJson(res, 409, { error: 'هذا البريد مسجل مسبقًا. سجّل الدخول بدلًا من ذلك.' });
    const token = randomBytes(32).toString('hex'); sessions.set(token, { email, expiresAt: Date.now() + 7 * 24 * 60 * 60_000 });
    return sendJson(res, 201, { user: { name, email, scanSitesUsed: 0, scanSiteLimit: MAX_ACCOUNT_SCAN_SITES } }, { 'Set-Cookie': sessionCookie(token) });
  }
  if (req.method === 'POST' && pathname === '/api/auth/login') {
    if (!allowAuthAttempt(req)) return sendJson(res, 429, { error: 'محاولات كثيرة. انتظر قليلًا ثم أعد المحاولة.' });
    const input = await readBody(req);
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (!email || !password || password.length > 256) return sendJson(res, 401, { error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة.' });
    const user = (await readUsers()).find(item => item.email === email);
    if (!user) return sendJson(res, 401, { error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة.' });
    const candidate = Buffer.from(await scrypt(password, user.salt, 64));
    const expected = Buffer.from(user.passwordHash, 'hex');
    if (expected.length !== candidate.length || !timingSafeEqual(candidate, expected)) return sendJson(res, 401, { error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة.' });
    if (PAYMENT_REQUIRED && !user.paidAt) return sendJson(res, 402, { error: 'الاشتراك غير مدفوع أو لم يتم تأكيد الدفع.' });
    const token = randomBytes(32).toString('hex'); sessions.set(token, { email, expiresAt: Date.now() + 7 * 24 * 60 * 60_000 });
    return sendJson(res, 200, { user: { name: user.name, email, ...accountUsage(user) } }, { 'Set-Cookie': sessionCookie(token) });
  }
  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const session = sessionUser(req); if (session) sessions.delete(session.token);
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
  }
  /* ====== مفتاح AI API لكل حساب + استدعاء المساعد عبر مزود حقيقي ====== */
  if (pathname.startsWith('/api/ai/') && req.method === 'POST' &&
      !hasJsonContentType(req))
    return sendJson(res, 415, { error: 'نوع بيانات الطلب غير مدعوم.' });
  const session = pathname.startsWith('/api/ai/') ? sessionUser(req) : null;
  if (req.method === 'GET' && pathname === '/api/ai/key') {
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    const user = (await readUsers()).find(item => item.email === session.email);
    if (!user) return sendJson(res, 401, { error: 'الجلسة غير صالحة.' });
    const provider = VALID_AI_PROVIDERS.includes(user.aiProvider) ? user.aiProvider : 'openai';
    return sendJson(res, 200, { provider, model: AI_MODELS[provider], hasKey: Boolean(user.aiApiKey),
      maskedKey: maskKey(user.aiApiKey || ''), serverKey: !user.aiApiKey && Boolean(process.env.AI_API_KEY) });
  }
  if (req.method === 'POST' && pathname === '/api/ai/key') {
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    const input = await readBody(req);
    const provider = VALID_AI_PROVIDERS.includes(String(input.provider || '').toLowerCase()) ? String(input.provider).toLowerCase() : 'openai';
    const key = String(input.key || '').trim();
    if (key.length > 512) return sendJson(res, 400, { error: 'المفتاح طويل جداً (الحد 512 حرفاً).' });
    if (key && !/^[\x21-\x7e]+$/u.test(key)) return sendJson(res, 400, { error: 'صيغة المفتاح غير صالحة (أحرف غير مسموحة أو مسافات).' });
    const updated = await mutateUsers(async () => {
      const users = await readUsers();
      const user = users.find(item => item.email === session.email);
      if (!user) return null;
      user.aiProvider = provider;
      if (key) user.aiApiKey = key;
      else if (input.clear === true) delete user.aiApiKey;
      await writeUsers(users);
      return { provider: user.aiProvider, model: AI_MODELS[user.aiProvider], hasKey: Boolean(user.aiApiKey), maskedKey: maskKey(user.aiApiKey || '') };
    });
    if (!updated) return sendJson(res, 404, { error: 'الحساب غير موجود؛ سجّل الدخول من جديد.' });
    return sendJson(res, 200, updated);
  }
  if (req.method === 'POST' && pathname === '/api/ai/ask') {
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    // Question + recent turns + bounded scan context can exceed the default 16 KB body cap.
    const input = await readBody(req, 128 * 1024);
    const conversation = buildAgentMessages(input);
    if (!conversation.question) return sendJson(res, 400, { error: 'السؤال مطلوب.' });
    const user = (await readUsers()).find(item => item.email === session.email);
    if (!user) return sendJson(res, 401, { error: 'الجلسة غير صالحة.' });
    const { provider, apiKey } = resolveAiCredentials(user);
    if (!apiKey) return sendJson(res, 409, { error: 'no-api-key', message: 'أضف مفتاح AI API من الإعدادات لتشغيل الوكيل الأمني.' });
    if (!allowScannerAttempt(session.email, '/ai/ask'))
      return sendJson(res, 429, { error: 'rate-limited', message: 'طلبات كثيرة للوكيل. انتظر دقيقة ثم أعد المحاولة.' });
    const started = Date.now();
    try {
      const result = await aiProviderCall(provider, apiKey, AI_SYSTEM_PROMPT, conversation.messages);
      if (!result.ok) return sendJson(res, 502, { error: 'ai-provider-error', provider, message: result.error });
      return sendJson(res, 200, { text: result.text, provider, model: result.model, grounded: conversation.grounded, elapsed: Date.now() - started });
    } catch (error) {
      const timedOut = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      return sendJson(res, 502, { error: 'ai-provider-unreachable', provider,
        message: timedOut ? 'انتهت مهلة الاتصال بمزود الذكاء الاصطناعي؛ أعد المحاولة.' : String(error?.message || error).slice(0, 300) });
    }
  }
  /* ====== وكيل حل CTF: بدء المهمة + استعلام الحالة ====== */
  if (req.method === 'POST' && pathname === '/api/ai/ctf/start') {
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    const input = await readBody(req, (CTF_FILE_MAX_BYTES * 2) + 64 * 1024); // base64 file + fields
    const user = (await readUsers()).find(item => item.email === session.email);
    if (!user) return sendJson(res, 401, { error: 'الجلسة غير صالحة.' });
    const { provider, apiKey } = resolveAiCredentials(user);
    if (!apiKey) return sendJson(res, 409, { error: 'no-api-key', message: 'أضف مفتاح AI API من الإعدادات لتشغيل وكيل الـCTF.' });
    if (!allowScannerAttempt(session.email, '/ai/ctf'))
      return sendJson(res, 429, { error: 'rate-limited', message: 'طلبات كثيرة لوكيل CTF. انتظر دقيقة ثم أعد المحاولة.' });
    const active = [...ctfJobs.values()].filter(j => j.email === session.email && j.status === 'running').length;
    if (active >= CTF_MAX_ACTIVE_PER_USER)
      return sendJson(res, 429, { error: 'busy', message: 'لديك مهمة CTF قيد التنفيذ بالفعل. انتظر انتهاءها.' });

    const target = String(input.target || '').trim().slice(0, 2000);
    const flagFormat = String(input.flagFormat || '').trim().slice(0, 200);
    const notes = String(input.notes || '').slice(0, 200_000);
    const unlimited = input.unlimited === true || parseInt(input.maxSteps, 10) === 0;
    const maxSteps = unlimited ? 0 : Math.min(Math.max(parseInt(input.maxSteps, 10) || CTF_MAX_STEPS_DEFAULT, 1), CTF_MAX_STEPS_CAP);
    let file = null, filename = String(input.filename || 'upload').slice(0, 200);
    if (input.fileBase64) {
      try { file = Buffer.from(String(input.fileBase64), 'base64'); } catch { file = null; }
      if (file && file.length > CTF_FILE_MAX_BYTES)
        return sendJson(res, 413, { error: 'file-too-large', message: `الملف أكبر من الحد (${Math.floor(CTF_FILE_MAX_BYTES / 1024 / 1024)}MB).` });
      if (file && file.length === 0) file = null;
    }
    if (!target && !file && !notes)
      return sendJson(res, 400, { error: 'empty', message: 'أدخل هدفاً (URL) أو ارفع ملفاً أو الصق نص التحدي.' });

    cleanupCtfJobs();
    const jobId = randomBytes(12).toString('hex');
    const job = { email: session.email, status: 'running', steps: [], solved: false, flag: null,
      reason: null, startedAt: Date.now(), finishedAt: null, provider, model: AI_MODELS[provider] };
    ctfJobs.set(jobId, job);
    const identityIp = clientIpForAudit(req);

    // Run the agent loop in the background; the client polls /status for progress.
    (async () => {
      try {
        const result = await solveCtf({
          target, flagFormat, notes, file, filename, maxSteps, unlimited,
          callModel: messages => aiProviderCall(provider, apiKey, CTF_SYSTEM_PROMPT, messages),
          scan: target ? (t => internalQuickScan(session.email, identityIp, t || target)) : null,
          fileScan: file ? (() => internalFileScan(session.email, identityIp, file, filename)) : null,
          onStep: step => { if (job.steps.length < 600) job.steps.push({ ...step, at: Date.now() }); },
        });
        job.solved = result.solved; job.flag = result.flag; job.reason = result.reason;
        job.status = result.solved ? 'solved' : 'done';
        if (result.solved) bumpCtfSolved();
      } catch (error) {
        job.status = 'error';
        job.reason = String(error?.message || error).slice(0, 300);
        job.steps.push({ type: 'error', message: job.reason, at: Date.now() });
      } finally { job.finishedAt = Date.now(); saveCtfMemorySoon(); }
    })();

    return sendJson(res, 200, { jobId, provider, model: AI_MODELS[provider], maxSteps, unlimited });
  }
  if (req.method === 'GET' && pathname === '/api/ai/ctf/status') {
    if (!session) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
    const id = new URL(req.url, 'http://localhost').searchParams.get('id') || '';
    const job = ctfJobs.get(id);
    if (!job || job.email !== session.email) return sendJson(res, 404, { error: 'not-found', message: 'المهمة غير موجودة أو انتهت صلاحيتها.' });
    return sendJson(res, 200, {
      status: job.status, solved: job.solved, flag: job.flag, reason: job.reason,
      provider: job.provider, model: job.model, steps: job.steps,
      elapsed: (job.finishedAt || Date.now()) - job.startedAt,
    });
  }
  return false;
}
// Best-effort real scan for the CTF agent: calls the scan-server quick-scan
// (Nmap + SQLmap) with the same signed-identity headers proxyScanner uses, and
// returns a compact text summary. Never throws into the agent loop.
async function internalQuickScan(identityUser, identityIp, target) {
  try {
    const url = `http://127.0.0.1:${scanPort}/quick-scan`;
    const identityTime = String(Date.now());
    const identityPayload = [identityTime, TENANT_ID, identityUser, identityIp].join('\n');
    const headers = {
      'content-type': 'application/json',
      'x-reasonix-user': identityUser,
      'x-reasonix-tenant': TENANT_ID,
      'x-reasonix-ip': identityIp,
      'x-reasonix-issued-at': identityTime,
      'x-reasonix-signature': createHmac('sha256', DATA_ENCRYPTION_KEY).update(identityPayload).digest('hex'),
    };
    const upstream = await fetch(url, { method: 'POST', headers, body: JSON.stringify({ target }), signal: AbortSignal.timeout(120_000) });
    const data = await upstream.json().catch(() => null);
    if (!upstream.ok || !data) return `تعذّر الفحص السريع (HTTP ${upstream.status}). استخدم أداة http يدوياً.`;
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const lines = findings.slice(0, 40).map(f =>
      `- [${f.sev}] ${f.title} @ ${f.ep || ''}${f.evidence?.length ? ' | ' + f.evidence.slice(0, 2).join(' ; ') : ''}`);
    const toolOut = Array.isArray(data.tools) ? data.tools.map(t => `${t.id}: ${String(t.output || t.status || '').slice(0, 800)}`).join('\n') : '';
    return `ملخص فحص ${data.target || target}:\n${lines.join('\n') || 'لا نتائج بارزة'}\n[مخرجات الأدوات]\n${toolOut}`.slice(0, 4000);
  } catch (error) {
    return `تعذّر الفحص السريع: ${String(error?.message || error).slice(0, 200)}. استخدم أداة http يدوياً.`;
  }
}
// Real file analysis for the CTF agent: uploads the challenge file to the scan
// server's /file-scan (binwalk, volatility, string extraction, embedded-file
// carving, …) and returns a compact summary. Never throws into the agent loop.
async function internalFileScan(identityUser, identityIp, buffer, filename) {
  try {
    const boundary = '----reasonixCTF' + randomBytes(10).toString('hex');
    const safeName = String(filename || 'upload').replace(/[\r\n"]/g, '').slice(0, 120);
    const head = Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${safeName}"\r\nContent-Type: application/octet-stream\r\n\r\n`);
    const tail = Buffer.from(`\r\n--${boundary}--\r\n`);
    const body = Buffer.concat([head, Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer), tail]);
    const identityTime = String(Date.now());
    const identityPayload = [identityTime, TENANT_ID, identityUser, identityIp].join('\n');
    const headers = {
      'content-type': `multipart/form-data; boundary=${boundary}`,
      'content-length': String(body.length),
      'x-reasonix-user': identityUser,
      'x-reasonix-tenant': TENANT_ID,
      'x-reasonix-ip': identityIp,
      'x-reasonix-issued-at': identityTime,
      'x-reasonix-signature': createHmac('sha256', DATA_ENCRYPTION_KEY).update(identityPayload).digest('hex'),
    };
    const upstream = await fetch(`http://127.0.0.1:${scanPort}/file-scan`, { method: 'POST', headers, body, signal: AbortSignal.timeout(180_000) });
    const data = await upstream.json().catch(() => null);
    if (!upstream.ok || !data) return `تعذّر فحص الملف بالأدوات (HTTP ${upstream.status}).`;
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const lines = findings.slice(0, 40).map(f => `- [${f.sev}] ${f.title}${f.evidence?.length ? ' | ' + f.evidence.slice(0, 2).join(' ; ') : ''}`);
    const toolOut = Array.isArray(data.tools) ? data.tools.map(t => `${t.id || t.name}: ${String(t.output || t.status || '').slice(0, 1200)}`).join('\n') : '';
    return `تحليل الملف بالأدوات (${safeName}):\n${lines.join('\n') || 'لا نتائج بارزة'}\n[مخرجات الأدوات]\n${toolOut}`.slice(0, 6000);
  } catch (error) {
    return `تعذّر فحص الملف بالأدوات: ${String(error?.message || error).slice(0, 200)}.`;
  }
}
function allowAuthAttempt(req) {
  const ip = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  if (authAttempts.size > 10_000) for (const [address, entry] of authAttempts) if (entry.resetAt <= now) authAttempts.delete(address);
  const record = authAttempts.get(ip) || { count: 0, resetAt: now + 15 * 60_000 };
  if (now > record.resetAt) { record.count = 0; record.resetAt = now + 15 * 60_000; }
  record.count++;
  authAttempts.set(ip, record);
  return record.count <= 20;
}
function sessionCookie(token, maxAge = 604800) {
  const secure = IS_PRODUCTION ? '; Secure' : '';
  return `reasonix_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`;
}

function clientIpForAudit(req) {
  const peer = String(req.socket.remoteAddress || 'unknown');
  if (!TRUSTED_PROXY_IPS.has(peer)) return peer;
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',').map(value => value.trim());
  for (let index = forwarded.length - 1; index >= 0; index--) {
    if (net.isIP(forwarded[index])) return forwarded[index];
  }
  return peer;
}

async function proxyScanner(req, res, pathname, search) {
  const session = sessionUser(req);
  const anonymousQuickScan = req.method === 'POST' && pathname === '/quick-scan';
  // The UI probes scanner readiness on the boot screen and status bar before
  // sign-in; /health exposes only non-sensitive status, so allow it anonymously
  // (otherwise every pre-auth probe logs a 401 in the console).
  const anonymousHealth = req.method === 'GET' && pathname === '/health';
  if (!session && !anonymousQuickScan && !anonymousHealth) return sendJson(res, 401, { error: 'يرجى تسجيل الدخول.' });
  const allowed = (req.method === 'GET' && ['/health', '/tools', '/knowledge', '/scan/status'].includes(pathname)) ||
    (req.method === 'POST' && ['/scan/start', '/scan/cancel', '/consent/accept', '/file-scan', '/quick-scan'].includes(pathname));
  if (!allowed) return sendJson(res, 404, { error: 'Not found' });
  if (anonymousQuickScan && !TENANT_ID)
    return sendJson(res, 503, { error: 'الفحص السريع غير متاح قبل إعداد نطاق المؤسسة.' });
  if (req.method === 'POST' && pathname !== '/file-scan' &&
      !String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json'))
    return sendJson(res, 415, { error: 'يجب إرسال بيانات الطلب بصيغة JSON.' });
  const identityIp = clientIpForAudit(req);
  const identityUser = session?.email || `anonymous-${identityIp}`.toLowerCase();
  if (req.method === 'POST' && !allowScannerAttempt(identityUser, pathname))
    return sendJson(res, 429, { error: 'طلبات كثيرة. انتظر دقيقة ثم أعد المحاولة.' });
  if (PAYMENT_REQUIRED && session) {
    const user = (await readUsers()).find(item => item.email === session.email);
    if (!user?.paidAt) return sendJson(res, 402, { error: 'الاشتراك غير مدفوع أو لم يتم تأكيد الدفع.' });
  }
  const forward = async () => {
    const target = `http://127.0.0.1:${scanPort}${pathname}${search}`;
    const headers = {};
    if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
    headers['x-reasonix-user'] = identityUser;
    const identityTime = String(Date.now());
    const identityPayload = [identityTime, TENANT_ID, identityUser, identityIp].join('\n');
    headers['x-reasonix-tenant'] = TENANT_ID;
    headers['x-reasonix-ip'] = identityIp;
    headers['x-reasonix-issued-at'] = identityTime;
    headers['x-reasonix-signature'] = createHmac('sha256', DATA_ENCRYPTION_KEY).update(identityPayload).digest('hex');
    const isUpload = pathname === '/file-scan' && req.method === 'POST';
    let input = null;
    let body;
    if (!['GET', 'HEAD'].includes(req.method)) {
      if (isUpload) {
        const declaredLength = Number(req.headers['content-length'] || 0);
        if (declaredLength > 52 * 1024 * 1024) throw new Error('Request too large');
        const chunks = []; let size = 0;
        for await (const chunk of req) { size += chunk.length; if (size > 52 * 1024 * 1024) throw new Error('Request too large'); chunks.push(chunk); }
        body = Buffer.concat(chunks);
      } else { input = await readBody(req); body = JSON.stringify(input); }
    }
    let siteKey = null;
    let reservation = null;
    if (req.method === 'POST' && pathname === '/scan/start') {
      siteKey = siteKeyFromTarget(input?.target);
      if (!siteKey) return sendJson(res, 400, { code: 'invalid-site', error: 'تعذر تحديد الموقع من العنوان. أدخل نطاقًا أو عنوان IP صالحًا.' });
      try { reservation = await reserveAccountSite(session.email, siteKey); }
      catch (error) {
        console.error('scan site quota save failed:', error);
        return sendJson(res, 503, { code: 'site-quota-save-failed', error: 'تعذر حفظ حصة المواقع لهذا الحساب؛ لم يبدأ الفحص. حاول مرة أخرى.' });
      }
      if (!reservation.allowed) {
        if (reservation.code === 'account-not-found') return sendJson(res, 401, { error: 'الحساب غير موجود؛ سجّل الدخول من جديد.' });
        return sendJson(res, 403, { code: 'site-limit-reached', scanSitesUsed: reservation.used, scanSiteLimit: MAX_ACCOUNT_SCAN_SITES,
          error: 'وصلت إلى الحد الأقصى: أربعة مواقع مختلفة لهذا الحساب. تستطيع إعادة فحص موقع سبق فحصه، لكن لا يمكن إضافة موقع خامس.' });
      }
    }
    try {
      if (isUpload) headers['content-length'] = String(body.length);
      const upstream = await fetch(target, { method: req.method, headers, body });
      const responseBody = Buffer.from(await upstream.arrayBuffer());
      if (pathname === '/quick-scan') {
        let payload;
        try { payload = JSON.parse(responseBody.toString('utf8')); }
        catch { return sendJson(res, 502, { error: 'تعذر قراءة نتيجة الفحص السريع.' }); }
        if (upstream.ok && payload?.ok === true) {
          const tools = Array.isArray(payload.tools) ? payload.tools
            .filter(tool => ['nmap', 'sqlmap'].includes(tool?.id))
            .map(tool => ({
              id: tool.id,
              name: tool.id,
              installed: Boolean(tool.installed),
              status: String(tool.status || 'unknown').slice(0, 32),
              command: String(tool.command || '').slice(0, 2000),
              note: String(tool.note || '').slice(0, 500),
              elapsed: Math.max(0, Math.min(300_000, Number(tool.elapsed) || 0)),
              output: String(tool.output || '').slice(0, 2000),
            })) : [];
          const findings = Array.isArray(payload.findings) ? payload.findings.slice(0, 100).map(finding => ({
            k: String(finding?.k || '').slice(0, 120),
            sev: ['critical', 'high', 'medium', 'low', 'info'].includes(finding?.sev) ? finding.sev : 'info',
            title: String(finding?.title || 'نتيجة فحص').slice(0, 240),
            desc: String(finding?.desc || '').slice(0, 2000),
            ep: String(finding?.ep || '').slice(0, 500),
            cvss: Number.isFinite(Number(finding?.cvss)) ? Math.max(0, Math.min(10, Number(finding.cvss))) : 0,
            real: finding?.real === true,
            evidence: Array.isArray(finding?.evidence)
              ? finding.evidence.slice(0, 20).map(item => String(item).slice(0, 500)) : [],
            fix: Array.isArray(finding?.fix)
              ? finding.fix.slice(0, 20).map(item => String(item).slice(0, 500)) : [],
            cwe: String(finding?.cwe || '').slice(0, 40),
            source: String(finding?.source || '').slice(0, 100),
          })) : [];
          const counts = Object.fromEntries(['critical', 'high', 'medium', 'low', 'info']
            .map(severity => [severity, Math.max(0, Math.min(100, Number(payload.counts?.[severity]) || 0))]));
          // تعلّم تراكمي: خزّن نتائج هذا الفحص (المصرَّح به — مرّ ببوابة النطاق/الموافقة
          // في scan-server) في Postgres، فتتحسّن المنصّة وتقارن عبر الزمن. أفضل جهد.
          brainStore.recordScanFindings(TENANT_ID_VALUE, String(payload.target || '').slice(0, 300), findings)
            .catch(() => { /* never block a scan response */ });
          return sendJson(res, upstream.status, { ok: true, target: String(payload.target || '').slice(0, 2000), tools, findings, counts,
            disclaimer: 'فحص سريع محدود (Nmap + SQLmap). عدم ظهور نتائج لا يثبت خلو الهدف من الثغرات.' });
        }
        const status = upstream.status === 200 ? 400 : upstream.status;
        const errors = {
          400: 'هدف غير صالح — أدخل نطاقاً أو عنوان IP صحيحاً.',
          403: payload?.error === 'target-not-public'
            ? 'الهدف يُحل إلى عنوان داخلي غير عام؛ تم رفض الفحص لحماية الشبكة الداخلية.'
            : 'الهدف خارج قائمة الأهداف المسموح بفحصها على هذا الخادم (REASONIX_ALLOWED_DOMAINS).',
          409: 'يوجد فحص سريع جارٍ لهذا الهدف.',
          429: 'تم تجاوز حد الفحص السريع؛ حاول لاحقاً.',
        };
        return sendJson(res, status, { code: String(payload?.error || '').slice(0, 60), error: errors[status] || 'تعذر إكمال الفحص السريع.' });
      }
      if (siteKey && reservation) {
        let payload;
        try { payload = JSON.parse(responseBody.toString('utf8')); } catch { payload = null; }
        const started = upstream.ok && typeof payload?.scanId === 'string';
        if (!started && reservation.added) await releaseAccountSite(session.email, siteKey);
        if (started) return sendJson(res, upstream.status, { ...payload, scanSitesUsed: reservation.used, scanSiteLimit: MAX_ACCOUNT_SCAN_SITES });
      }
      res.writeHead(upstream.status, { 'Content-Type': upstream.headers.get('content-type') || 'application/json', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
      res.end(responseBody);
    } catch (error) {
      if (siteKey && reservation?.added) {
        try { await releaseAccountSite(session.email, siteKey); }
        catch (releaseError) { console.error('scan site quota rollback failed:', releaseError); }
      }
      throw error;
    }
  };
  if (pathname === '/file-scan' && req.method === 'POST') {
    if (activeFileUploads >= MAX_CONCURRENT_FILE_UPLOADS) {
      req.resume();
      return sendJson(res, 429, { code: 'upload-busy', error: 'هناك عمليتا تحليل ملفات قيد التنفيذ؛ انتظر قليلاً ثم أعد المحاولة.' });
    }
    activeFileUploads++;
    try { return await forward(); }
    finally { activeFileUploads--; }
  }
  if (req.method === 'POST' && pathname === '/scan/start') return serializeScanStart(session.email, forward);
  return forward();
}
function allowScannerAttempt(email, pathname) {
  const key = email + ':' + pathname;
  const now = Date.now();
  if (scannerAttempts.size > 10_000) for (const [entryKey, entry] of scannerAttempts) if (entry.resetAt <= now) scannerAttempts.delete(entryKey);
  let record = scannerAttempts.get(key);
  if (!record || now >= record.resetAt) record = { count: 0, resetAt: now + 60_000 };
  record.count++;
  scannerAttempts.set(key, record);
  const limit = pathname === '/scan/start' ? 3 : pathname === '/quick-scan' ? 5 : 10;
  return record.count <= limit;
}

const server = http.createServer(async (req, res) => {
  try {
    let parsedUrl;
    try { parsedUrl = new URL(req.url, 'http://localhost'); }
    catch { return sendJson(res, 400, { code: 'invalid-url', error: 'عنوان الطلب غير صالح.' }); }
    const pathname = parsedUrl.pathname;
    if (req.method !== 'GET' && req.method !== 'HEAD' && pathname.startsWith('/api/') && !hasSameOrigin(req))
      return sendJson(res, 403, { code: 'cross-origin-request', error: 'تم رفض الطلب لأنه لم يصدر من نفس موقع التطبيق.' });
    // Public, non-sensitive counter for the landing page (no auth).
    if (pathname === '/api/ctf/stats' && (req.method === 'GET' || req.method === 'HEAD')) {
      return sendJson(res, 200, { solved: ctfSolvedTotal });
    }
    if (pathname.startsWith('/api/scanner/')) {
      await proxyScanner(req, res, pathname.slice('/api/scanner'.length), parsedUrl.search);
      return;
    }
    if (pathname.startsWith('/api/auth/') || pathname.startsWith('/api/ai/')) {
      const handled = await authRoute(req, res, pathname);
      if (handled === false) sendJson(res, 404, { error: 'Not found' });
      return;
    }
    // Static routes: '/' serves the marketing landing page; the scanner app is
    // served at '/app' (and '/index.html' for compatibility).
    const STATIC_ROUTES = {
      '/': 'landing.html',
      '/landing.html': 'landing.html',
      '/app': 'index.html',
      '/index.html': 'index.html',
      '/reasonix-logo.svg': 'reasonix-logo.svg',
      '/reasonix-mark.svg': 'reasonix-mark.svg',
    };
    const staticFile = STATIC_ROUTES[pathname];
    if (!staticFile) return sendJson(res, 404, { error: 'Not found' });
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return sendJson(res, 405, { error: 'الطريقة غير مسموحة لهذا المسار.' }, { Allow: 'GET, HEAD' });
    }
    const f = path.join(ROOT, staticFile);
    const isHtml = path.extname(f) === '.html';
    const nonce = isHtml ? randomBytes(18).toString('base64') : '';
    const body = await readFile(f);
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)], 'Cache-Control': 'no-store', ...SECURITY_HEADERS,
      ...(isHtml ? { 'Content-Security-Policy': contentSecurityPolicy(nonce) } : {}) });
    if (req.method === 'HEAD') res.end();
    else res.end(isHtml ? body.toString('utf8').replaceAll('__REASONIX_NONCE__', nonce) : body);
  } catch (error) {
    console.error('request failed:', req.method, req.url, error);
    if (res.headersSent) return res.destroy();
    if (error instanceof SyntaxError) return sendJson(res, 400, { code: 'invalid-json', error: 'بيانات الطلب غير صالحة. حدّث الصفحة وأعد المحاولة.' });
    if (error.message === 'Request too large') return sendJson(res, 413, { code: 'request-too-large', error: 'حجم الطلب أكبر من المسموح.' });
    if (req.url?.split('?')[0] === '/api/auth/signup') return sendJson(res, 503, { code: 'signup-failed', error: registrationFailure(error) });
    return sendJson(res, 500, { code: 'request-failed', error: 'حدث خطأ داخلي أثناء معالجة الطلب. أعد المحاولة بعد قليل.' });
  }
});
// Keep idle connections open longer than typical reverse-proxy idle timeouts (Railway and
// other load balancers); Node's 5 s default causes sporadic resets/502s on reused sockets.
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
await initializeEncryptedUserStore();
await loadCtfMemory();
await loadCtfStats();
console.log(`CTF brain store: ${brainStore.backendName()}${experienceSize() ? ` — ${experienceSize()} fingerprint(s) loaded` : ' (empty — learns from live solves)'}.`);
server.listen(PORT, process.env.HOST || (IS_PRODUCTION ? '0.0.0.0' : '127.0.0.1'), () => {
  console.log(`http://127.0.0.1:${PORT}`);
  // تشغيل خادم الفحص الحقيقي تلقائياً — الواجهة تستخدمه إن كان متاحاً
  let shuttingDown = false;
  let scanHttpServer;
  let scanServerStarting = false;
  const startScan = async () => {
    if (shuttingDown || scanServerStarting || scanHttpServer?.listening) return;
    scanServerStarting = true;
    try {
      const scannerModule = await import('./scan-server.mjs');
      scanHttpServer = scannerModule.default;
      await new Promise((resolve, reject) => {
        const onError = error => { scanHttpServer.off('listening', onListening); reject(error); };
        const onListening = () => { scanHttpServer.off('error', onError); resolve(); };
        scanHttpServer.once('error', onError);
        scanHttpServer.once('listening', onListening);
        scanHttpServer.listen(scanPort, '127.0.0.1');
      });
      const address = scanHttpServer.address();
      if (address && typeof address === 'object') scanPort = address.port;
      console.log(`scan-server ready → http://127.0.0.1:${scanPort}`);
    } catch (error) {
      if (error.code === 'EADDRINUSE' && scanPort !== 0) {
        console.warn(`Scanner port ${scanPort} is already in use; retrying on an available local port.`);
        scanPort = 0;
        setTimeout(startScan, 0);
        return;
      }
      console.error('scan-server start failed:', error.message);
      if (!shuttingDown) setTimeout(startScan, 2000);
    } finally { scanServerStarting = false; }
  };
  startScan();
  const stop = () => { shuttingDown = true; server.close(); scanHttpServer?.close(); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  if (process.argv.includes('--open')) exec(`start "" http://127.0.0.1:${PORT}`, { shell: 'powershell.exe' });
});
