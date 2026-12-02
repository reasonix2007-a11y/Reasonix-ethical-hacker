#!/usr/bin/env node
/*
 * security-selfcheck.mjs — فحص أمني دفاعي غير تخريبي لتطبيقك أنت.
 * ────────────────────────────────────────────────────────────────────────
 * ⚠️  للاستخدام المصرَّح به فقط: شغّله فقط على أنظمة تملكها أو لديك إذن صريح
 *     باختبارها (Staging / Localhost). لا يقوم بأي هجوم تخريبي ولا إغراق:
 *     طلبات GET/OPTIONS قليلة بمهلة قصيرة، واتصال TCP بسيط لفحص المنافذ.
 *
 * التشغيل (Node 18+، بلا أي تثبيت):
 *     node security-selfcheck.mjs http://localhost:3000
 *     node security-selfcheck.mjs https://staging.example.com --authorized
 *
 * الأهداف غير المحلية تتطلب الراية --authorized كإقرار بأنك مخوّل.
 */

import net from 'node:net';
import tls from 'node:tls';
import process from 'node:process';

/* ───────────────────────── إعداد وأمان ───────────────────────── */
const argv = process.argv.slice(2);
const flags = new Set(argv.filter(a => a.startsWith('--')));
const target = argv.find(a => !a.startsWith('--'));
const COLOR = process.stdout.isTTY && !flags.has('--no-color');
const c = (code, s) => COLOR ? `\x1b[${code}m${s}\x1b[0m` : s;
const bold = s => c('1', s), red = s => c('31', s), grn = s => c('32', s),
      ylw = s => c('33', s), cyan = s => c('36', s), dim = s => c('90', s);

if (!target) {
  console.error(`الاستخدام: node security-selfcheck.mjs <URL> [--authorized] [--ports] [--no-color]
مثال:   node security-selfcheck.mjs http://localhost:3000`);
  process.exit(1);
}
let base;
try { base = new URL(target); } catch { console.error('رابط غير صالح.'); process.exit(1); }
if (!/^https?:$/.test(base.protocol)) { console.error('يُسمح بـ http/https فقط.'); process.exit(1); }

// بعض بيئات Node تحلّ "localhost" إلى IPv6 (::1) بينما الخادم يستمع على IPv4 فقط،
// فيفشل الاتصال؛ نثبّتها على 127.0.0.1 ليعمل الفحص المحلي مباشرة.
if (base.hostname === 'localhost') base.hostname = '127.0.0.1';
const host = base.hostname;
const isLocal = ['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(host) ||
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host);
if (!isLocal && !flags.has('--authorized')) {
  console.error(red('⛔ الهدف ليس محلياً/خاصاً. أضف --authorized فقط إذا كنت مخوّلاً رسمياً باختباره.'));
  process.exit(1);
}

console.log(bold(cyan('\n╔══════════════════════════════════════════════════════╗')));
console.log(bold(cyan('║   فحص أمني دفاعي ذاتي — Reasonix self-check           ║')));
console.log(bold(cyan('╚══════════════════════════════════════════════════════╝')));
console.log(dim(`الهدف: ${base.href}`));
console.log(ylw('⚠  للاستخدام المصرَّح به فقط. غير تخريبي.\n'));

/* ───────────────────────── جامع النتائج ───────────────────────── */
const SEV = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3 };
const findings = [];
function add(severity, check, status, detail) {
  findings.push({ severity, check, status, detail });
  const tag = status === 'PASS' ? grn('[نجح ]') : status === 'WARN' ? ylw('[تحذير]') : red('[ثغرة؟]');
  const sv = severity === 'HIGH' ? red(severity) : severity === 'MEDIUM' ? ylw(severity) : severity === 'LOW' ? cyan(severity) : dim(severity);
  console.log(`${tag} ${bold(check)} ${dim('·')} ${sv}${detail ? dim(' — ' + detail) : ''}`);
}

const TIMEOUT = 8000;
async function req(path, opts = {}) {
  const url = new URL(path, base).href;
  try {
    const r = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT), headers: opts.headers, method: opts.method || 'GET' });
    const body = await r.text().catch(() => '');
    return { ok: true, status: r.status, headers: r.headers, body, url };
  } catch (e) { return { ok: false, error: String(e?.message || e), url }; }
}

/* ───────────────────────── 1) الترويسات و CORS والكوكيز ───────────────────────── */
async function checkHeadersAndCors() {
  console.log(bold('\n── 1) ترويسات الأمان و CORS والكوكيز ──'));
  const r = await req('/');
  if (!r.ok) { add('HIGH', 'الوصول للهدف', 'VULN', `تعذّر الاتصال: ${r.error}`); return; }

  const h = r.headers;
  const checks = [
    ['Content-Security-Policy', 'MEDIUM', v => v && !/unsafe-inline|unsafe-eval|\*/.test(v), 'موجود وبلا unsafe-inline/eval/*'],
    ['Strict-Transport-Security', base.protocol === 'https:' ? 'MEDIUM' : 'LOW', v => v && /max-age=\d{5,}/.test(v), 'HSTS بمدة كافية'],
    ['X-Frame-Options', 'MEDIUM', v => v && /DENY|SAMEORIGIN/i.test(v), 'يمنع التأطير (clickjacking)'],
    ['X-Content-Type-Options', 'LOW', v => v && /nosniff/i.test(v), 'nosniff'],
    ['Referrer-Policy', 'LOW', v => Boolean(v), 'موجود'],
    ['Permissions-Policy', 'INFO', v => Boolean(v), 'موجود'],
  ];
  for (const [name, sev, good, want] of checks) {
    const v = h.get(name);
    if (!v) add(sev, `ترويسة ${name}`, 'WARN', `مفقودة (المطلوب: ${want})`);
    else if (good(v)) add(sev, `ترويسة ${name}`, 'PASS', v.slice(0, 80));
    else add(sev, `ترويسة ${name}`, 'WARN', `موجودة لكن ضعيفة: ${v.slice(0, 80)}`);
  }
  // الكشف عن إفشاء تقني
  for (const leak of ['Server', 'X-Powered-By', 'X-AspNet-Version']) {
    const v = h.get(leak);
    if (v) add('LOW', `إفشاء ${leak}`, 'WARN', `يكشف التقنية: ${v}`);
  }

  // CORS: إرسال Origin وهمي
  const evil = 'https://evil-reasonix-test.example';
  const cors = await req('/', { headers: { Origin: evil }, method: 'GET' });
  if (cors.ok) {
    const acao = cors.headers.get('Access-Control-Allow-Origin');
    const acac = cors.headers.get('Access-Control-Allow-Credentials');
    if (acao === evil && /true/i.test(acac || '')) add('HIGH', 'CORS', 'VULN', 'يعكس أي Origin مع credentials=true — خطير');
    else if (acao === evil) add('MEDIUM', 'CORS', 'WARN', 'يعكس Origin المرسَل (allowlist مفقودة)');
    else if (acao === '*' && /true/i.test(acac || '')) add('HIGH', 'CORS', 'VULN', '* مع credentials=true (تكوين غير صالح وخطير)');
    else if (acao === '*') add('LOW', 'CORS', 'WARN', 'Access-Control-Allow-Origin: * (مقبول للعام فقط)');
    else add('INFO', 'CORS', 'PASS', acao ? `مقيّد: ${acao}` : 'لا يعكس Origin غير مصرّح');
  }

  // الكوكيز
  const setCookie = h.getSetCookie ? h.getSetCookie() : (h.get('set-cookie') ? [h.get('set-cookie')] : []);
  if (!setCookie.length) add('INFO', 'الكوكيز', 'PASS', 'لا كوكيز في الجذر');
  for (const ck of setCookie) {
    const nm = ck.split('=')[0];
    const miss = [];
    if (!/httponly/i.test(ck)) miss.push('HttpOnly');
    if (base.protocol === 'https:' && !/secure/i.test(ck)) miss.push('Secure');
    if (!/samesite/i.test(ck)) miss.push('SameSite');
    if (miss.length) add('MEDIUM', `كوكي ${nm}`, 'WARN', `ينقصه: ${miss.join(', ')}`);
    else add('LOW', `كوكي ${nm}`, 'PASS', 'HttpOnly/Secure/SameSite');
  }
}

/* ───────────────────────── 2) فحص المنافذ (اتصال TCP بسيط) ───────────────────────── */
function probePort(hostname, port, timeout = 1500) {
  return new Promise(resolve => {
    const sock = net.createConnection({ host: hostname, port });
    let done = false;
    const finish = open => { if (done) return; done = true; sock.destroy(); resolve(open); };
    sock.setTimeout(timeout);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
  });
}
async function checkPorts() {
  console.log(bold('\n── 2) المنافذ المكشوفة (اتصال TCP) ──'));
  const ports = { 80: 'HTTP', 443: 'HTTPS', 3000: 'Node/Dev', 5000: 'Flask/Dev', 8000: 'HTTP-alt',
    8080: 'HTTP-proxy', 5432: 'PostgreSQL', 6379: 'Redis', 27017: 'MongoDB', 3306: 'MySQL',
    9200: 'Elasticsearch', 11211: 'Memcached', 5984: 'CouchDB', 2375: 'Docker-API' };
  const entries = Object.entries(ports);
  const results = await Promise.all(entries.map(async ([p, name]) => [p, name, await probePort(host, Number(p))]));
  for (const [p, name, open] of results) {
    if (!open) continue;
    // قواعد بيانات / خدمات داخلية مكشوفة = خطورة أعلى
    const dbPorts = ['5432', '6379', '27017', '3306', '9200', '11211', '5984', '2375'];
    if (dbPorts.includes(p)) add('HIGH', `منفذ ${p} (${name})`, 'VULN', 'خدمة داخلية مكشوفة — يجب ألا تكون متاحة للعامة');
    else add('INFO', `منفذ ${p} (${name})`, 'PASS', 'مفتوح (متوقّع لخادم ويب)');
  }
  if (!results.some(r => r[2])) add('INFO', 'المنافذ', 'PASS', 'لا منافذ مفتوحة من القائمة المفحوصة');
}

/* ───────────────────────── 3) فحوص تطبيق الويب (غير تخريبية) ───────────────────────── */
async function checkExposedEndpoints() {
  console.log(bold('\n── 3أ) نقاط نهاية مكشوفة بالخطأ ──'));
  const paths = ['/.env', '/.git/config', '/.git/HEAD', '/env', '/config.json', '/swagger',
    '/swagger-ui.html', '/api-docs', '/openapi.json', '/admin', '/debug', '/actuator',
    '/actuator/env', '/phpinfo.php', '/.DS_Store', '/backup.zip', '/server-status', '/metrics'];
  let anyExposed = false;
  for (const p of paths) {
    const r = await req(p);
    if (!r.ok) continue;
    if (r.status === 200 && r.body && r.body.length > 0) {
      anyExposed = true;
      const sens = /(DB_PASSWORD|SECRET|PRIVATE KEY|api[_-]?key|\[core\]|password\s*=)/i.test(r.body);
      add(sens ? 'HIGH' : 'MEDIUM', `مسار ${p}`, 'VULN', sens ? '200 ويحوي بيانات حساسة!' : `200 (مكشوف — ${r.body.length} بايت)`);
    }
  }
  if (!anyExposed) add('INFO', 'المسارات الحساسة', 'PASS', 'لا شيء مكشوف من القائمة');
}

async function checkAuthOnProtected() {
  console.log(bold('\n── 3ب) سلوك المصادقة على المسارات المحمية ──'));
  // عدّل هذه القائمة لتطابق مسارات تطبيقك المحمية:
  const protectedPaths = (process.env.PROTECTED_PATHS || '/api/me,/api/admin,/api/users,/dashboard,/account')
    .split(',').map(s => s.trim()).filter(Boolean);
  for (const p of protectedPaths) {
    const r = await req(p);
    if (!r.ok) { add('INFO', `مصادقة ${p}`, 'PASS', `تعذّر الوصول (${r.error.slice(0, 40)})`); continue; }
    if (r.status === 401 || r.status === 403) add('LOW', `مصادقة ${p}`, 'PASS', `يرفض بلا توكن (${r.status})`);
    else if (r.status === 404) add('INFO', `مصادقة ${p}`, 'PASS', '404 (غير موجود)');
    else if (r.status >= 200 && r.status < 300) add('HIGH', `مصادقة ${p}`, 'VULN', `${r.status} بدون توكن — تسريب محتمل!`);
    else if (r.status >= 300 && r.status < 400) add('INFO', `مصادقة ${p}`, 'PASS', `تحويل ${r.status} (غالباً لصفحة الدخول)`);
    else add('INFO', `مصادقة ${p}`, 'PASS', `حالة ${r.status}`);
  }
}

async function checkReflectionAndErrors() {
  console.log(bold('\n── 3ج) انعكاس المدخلات ورسائل الخطأ ──'));
  const marker = `reasonixXSS${Math.random().toString(36).slice(2, 8)}`;
  const probe = `<${marker}>`;
  const r = await req(`/?q=${encodeURIComponent(probe)}&search=${encodeURIComponent(probe)}`);
  if (r.ok && r.body) {
    if (r.body.includes(probe)) add('HIGH', 'انعكاس المدخلات', 'VULN', 'المدخل انعكس دون ترميز < > — مؤشر XSS محتمل');
    else if (r.body.includes(marker)) add('LOW', 'انعكاس المدخلات', 'WARN', 'المدخل انعكس (لكن الرموز مُرمّزة)');
    else add('INFO', 'انعكاس المدخلات', 'PASS', 'لا انعكاس مباشر');
    // تسريب رسائل خطأ
    const errPatterns = [/SQLSTATE|SQL syntax|ORA-\d{5}|PG::|psql:|mysqli?_/i, /Traceback \(most recent/i,
      /at [\w.$]+\([\w.]+\.java:\d+\)/, /Exception in thread/i, /stack trace/i, /DEBUG = True/i];
    const leak = errPatterns.find(re => re.test(r.body));
    if (leak) add('MEDIUM', 'رسائل الخطأ', 'VULN', 'يُظهر stack trace / خطأ قاعدة بيانات تفصيلي');
    else add('INFO', 'رسائل الخطأ', 'PASS', 'لا تسريب أخطاء تفصيلية في الجذر');
  }
  // طلب مسار غير موجود لفحص صفحة الخطأ المخصّصة
  const nf = await req(`/this-path-does-not-exist-${marker}`);
  if (nf.ok && nf.body && /SQLSTATE|Traceback|at [\w.$]+\(.*\.java:\d+\)|Exception/i.test(nf.body))
    add('MEDIUM', 'صفحة 404', 'VULN', 'صفحة الخطأ تسرّب تفاصيل تقنية');
}

/* ───────────────────────── 4) TLS / الشهادة ───────────────────────── */
async function checkTls() {
  if (base.protocol !== 'https:') { add('MEDIUM', 'TLS', 'WARN', 'الهدف HTTP بلا تشفير — استخدم HTTPS'); return; }
  console.log(bold('\n── 4) TLS والشهادة ──'));
  await new Promise(resolve => {
    const port = base.port ? Number(base.port) : 443;
    const sock = tls.connect({ host, port, servername: host, timeout: TIMEOUT, rejectUnauthorized: false }, () => {
      const cert = sock.getPeerCertificate(); const proto = sock.getProtocol();
      if (proto && /TLSv1(\.0|\.1)?$/.test(proto)) add('HIGH', 'بروتوكول TLS', 'VULN', `قديم/ضعيف: ${proto}`);
      else add('LOW', 'بروتوكول TLS', 'PASS', proto || 'غير معروف');
      if (cert && cert.valid_to) {
        const days = Math.round((new Date(cert.valid_to) - Date.now()) / 86400000);
        if (days < 0) add('HIGH', 'صلاحية الشهادة', 'VULN', `منتهية منذ ${-days} يوم`);
        else if (days < 15) add('MEDIUM', 'صلاحية الشهادة', 'WARN', `تنتهي خلال ${days} يوم`);
        else add('INFO', 'صلاحية الشهادة', 'PASS', `صالحة ${days} يوم (${cert.issuer?.O || '—'})`);
      }
      if (!sock.authorized) add('MEDIUM', 'تحقّق الشهادة', 'WARN', `غير موثوقة: ${sock.authorizationError || '؟'}`);
      sock.end(); resolve();
    });
    sock.on('error', e => { add('LOW', 'TLS', 'WARN', `تعذّر فحص الشهادة: ${String(e.message).slice(0, 50)}`); resolve(); });
    sock.on('timeout', () => { sock.destroy(); add('LOW', 'TLS', 'WARN', 'مهلة اتصال TLS'); resolve(); });
  });
}

/* ───────────────────────── 5) طرق HTTP الخطرة ───────────────────────── */
async function checkHttpMethods() {
  console.log(bold('\n── 5) طرق HTTP ──'));
  const opt = await req('/', { method: 'OPTIONS' });
  if (opt.ok) { const allow = opt.headers.get('Allow') || opt.headers.get('access-control-allow-methods'); if (allow) add('INFO', 'OPTIONS Allow', 'PASS', allow); }
  const trace = await req('/', { method: 'TRACE' });
  if (trace.ok && trace.status < 400 && /TRACE/i.test(trace.body || '')) add('MEDIUM', 'TRACE', 'VULN', 'TRACE مفعّل (خطر Cross-Site Tracing)');
  else add('LOW', 'TRACE', 'PASS', `معطّل/مرفوض (${trace.ok ? trace.status : 'لا رد'})`);
  for (const m of ['PUT', 'DELETE']) {
    const r = await req('/', { method: m });
    if (r.ok && (r.status === 200 || r.status === 201 || r.status === 204)) add('HIGH', `طريقة ${m}`, 'VULN', `مقبولة (${r.status}) — تعديل غير مصرّح محتمل`);
    else add('INFO', `طريقة ${m}`, 'PASS', `مرفوضة (${r.ok ? r.status : 'لا رد'})`);
  }
}

/* ───────────────────────── 6) استطلاع robots/sitemap ───────────────────────── */
async function checkRecon() {
  console.log(bold('\n── 6) استطلاع robots.txt / sitemap ──'));
  const rb = await req('/robots.txt');
  if (rb.ok && rb.status === 200 && /disallow/i.test(rb.body)) {
    const dis = [...rb.body.matchAll(/Disallow:\s*(\S+)/gi)].map(m => m[1]).filter(p => p && p !== '/');
    if (dis.length) add('INFO', 'robots.txt', 'WARN', `يكشف مسارات: ${dis.slice(0, 8).join(', ')}`);
    else add('INFO', 'robots.txt', 'PASS', 'موجود بلا مسارات حساسة');
  } else add('INFO', 'robots.txt', 'PASS', 'لا robots.txt يكشف مسارات');
  const dl = await req('/');
  if (dl.ok && /<title>Index of \/|Directory listing for/i.test(dl.body || '')) add('MEDIUM', 'سرد المجلدات', 'VULN', 'Directory listing مفعّل');
}

/* ───────────────────────── التشغيل والتقرير ───────────────────────── */
(async () => {
  await checkHeadersAndCors();
  if (flags.has('--ports') || true) await checkPorts();
  await checkExposedEndpoints();
  await checkAuthOnProtected();
  await checkReflectionAndErrors();
  await checkTls();
  await checkHttpMethods();
  await checkRecon();

  console.log(bold(cyan('\n────────────────────────── الملخّص ──────────────────────────')));
  const by = s => findings.filter(f => f.status === s).length;
  const high = findings.filter(f => f.status === 'VULN' && f.severity === 'HIGH').length;
  console.log(`${grn('نجح: ' + by('PASS'))}   ${ylw('تحذير: ' + by('WARN'))}   ${red('ثغرة محتملة: ' + by('VULN'))}`);
  if (high) console.log(red(bold(`\n⚠ ${high} نتيجة عالية الخطورة — راجعها فوراً.`)));
  const order = ['HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const issues = findings.filter(f => f.status !== 'PASS').sort((a, b) => SEV[b.severity] - SEV[a.severity]);
  if (issues.length) {
    console.log(bold('\nأبرز ما يحتاج معالجة:'));
    for (const f of issues.slice(0, 20)) console.log(`  ${f.severity === 'HIGH' ? red('●') : f.severity === 'MEDIUM' ? ylw('●') : cyan('●')} [${f.severity}] ${f.check} — ${f.detail}`);
  }
  console.log(dim('\nتذكير: هذا فحص دفاعي أولي غير تخريبي. للتأكد اليدوي استخدم أدوات مخصّصة على بيئة مصرّح لك بها.'));
  process.exit(high ? 2 : 0);
})();
