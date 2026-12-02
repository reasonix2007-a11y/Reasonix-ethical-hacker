#!/usr/bin/env node
/* ------------------------------------------------------------------ */
/* scan-train.mjs — معايرة/تدريب محرّك كشف وكيل الفحص.                   */
/*                                                                      */
/* صدقٌ أولاً: وكيل الفحص (scan-server.mjs) قائم على قواعد حتمية وخطوط   */
/* أساس — ليس له "ذاكرة تعلّم" مثل وكيل CTF، ولا نعدّل ملفه. لذلك        */
/* "تدريبه" هنا يعني تحقّقاً حقيقياً وقابلاً للقياس من طريقة الكشف:       */
/* نغذّي دوال الكشف الحقيقية المُصدَّرة من scan-server.mjs بإدخالات       */
/*   • إيجابية: نفس ما تقدّمه الأهداف المعرَّضة محلياً (ثغرات مزروعة)،    */
/*     فنقيس الاستدعاء (recall): هل اكتشفها فعلاً؟                        */
/*   • حميدة (سليمة): فنقيس الدقّة (precision): هل تجنّب الإنذار الكاذب؟   */
/*                                                                      */
/* النتيجة قياس دقّة حقيقي بلا أي تلفيق، بلا تشغيل خادم، وبلا لمس         */
/* منطق هدف الفحص. أي فشل = فجوة حقيقية في قاعدة كشف نحسّنها.            */
/* ------------------------------------------------------------------ */

import {
  sensitiveFileExposure,
  apiEndpointExposure,
  analyzeSecurityHeaders,
  analyzeCookieSecurity,
  analyzeCorsPolicy,
  isAdminPanelResponse,
} from './scan-server.mjs';

// حمولات فعلية من الأهداف المعرَّضة محلياً (demo-vuln-target / vulnerable-site / test-target).
const ENV_BODY = 'DB_PASSWORD=DEMO_ONLY_NOT_A_SECRET\nAPI_KEY=DEMO_ONLY_NOT_A_KEY\nJWT_SECRET=DEMO_ONLY_NOT_A_SECRET';
const SQL_DUMP = '-- DEMO ONLY: no real users or credentials\nINSERT INTO demo_users VALUES (1, "training-user", "not-a-real-secret");';
const GIT_CFG = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://example.test/repo.git';
const SWAGGER = JSON.stringify({ openapi: '3.0.0', info: { title: 'Test API' } });
const ADMIN_HTML = '<html><head><title>Admin Panel</title></head><body>Login</body></html>';
const ADMIN_HTML2 = '<title>Admin Panel — Training Fixture</title><h1>Dashboard</h1><p>DEMO ONLY</p>';
const LOGIN_FORM = '<html><body><form><input name=user><input type="password" name=pass><button>Sign in</button></form></body></html>';

// حمولات حميدة (يجب ألّا تُطلق إنذاراً).
const BENIGN_HTML = '<!doctype html><html><head><title>Welcome</title></head><body>Hello world</body></html>';
const ENV_NO_SECRETS = 'GREETING=hello\n'; // تعيين واحد وبلا كلمة سرّية → ليس تسريباً
const HOME_PAGE = '<html><head><title>Demo Shop</title></head><body><h1>Demo Shop</h1></body></html>';

const ALL_HEADERS = {
  'content-type': 'text/html',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=63072000',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
};

// كل حالة: [الوصف, نتيجة الدالة, مُتوقَّع: صح=يجب أن يُكتشف / خطأ=يجب ألّا يُكتشف]
const detect = v => Boolean(v) && (Array.isArray(v) ? v.length > 0 : true);

const POSITIVE = [
  ['تسريب .env فيه أسرار', sensitiveFileExposure('/.env', ENV_BODY)],
  ['نسخة قاعدة بيانات .sql', sensitiveFileExposure('/backup.sql', SQL_DUMP)],
  ['تكوين .git مكشوف', sensitiveFileExposure('/.git/config', GIT_CFG)],
  ['توثيق API (swagger.json)', apiEndpointExposure('/swagger.json', 'application/json', SWAGGER)],
  ['ترويسات أمان ناقصة كلياً', analyzeSecurityHeaders({ 'content-type': 'text/html' }, false).missing],
  ['لوحة إدارة (عنوان Admin)', isAdminPanelResponse(ADMIN_HTML, BENIGN_HTML)],
  ['لوحة إدارة (Dashboard)', isAdminPanelResponse(ADMIN_HTML2, BENIGN_HTML)],
  ['استمارة دخول بكلمة سر', isAdminPanelResponse(LOGIN_FORM, BENIGN_HTML)],
  ['كوكي جلسة بلا HttpOnly/Secure/SameSite',
    analyzeCookieSecurity({ 'set-cookie': ['rsx_session=abc123demo'] }, true)],
  ['CORS يعكس Origin مع Credentials',
    analyzeCorsPolicy({ 'access-control-allow-origin': 'https://evil.example',
      'access-control-allow-credentials': 'true' }, 'https://evil.example').riskyReflection],
];

const NEGATIVE = [
  ['صفحة HTML عادية ليست .env', sensitiveFileExposure('/index.html', BENIGN_HTML)],
  ['.env بلا أسرار حقيقية', sensitiveFileExposure('/.env', ENV_NO_SECRETS)],
  ['swagger لكن HTML لا JSON', apiEndpointExposure('/swagger.json', 'text/html', BENIGN_HTML)],
  ['كل ترويسات الأمان موجودة', analyzeSecurityHeaders(ALL_HEADERS, true).missing],
  ['صفحة رئيسية ليست لوحة إدارة', isAdminPanelResponse(HOME_PAGE, BENIGN_HTML)],
  ['كوكي غير جلسة عبر HTTP', analyzeCookieSecurity({ 'set-cookie': ['theme=dark'] }, false)],
  ['CORS بلا عكس Origin', analyzeCorsPolicy({ 'access-control-allow-origin': "'self'" }, 'https://evil.example').riskyReflection],
];

console.log('🛡️  معايرة محرّك كشف وكيل الفحص — ضد كاشفاته الحقيقية المُصدَّرة');
console.log('═'.repeat(64));

let tp = 0, fn = 0;
console.log('\n[ اكتشاف الثغرات المزروعة — الاستدعاء recall ]');
for (const [label, result] of POSITIVE) {
  const ok = detect(result);
  console.log(`  ${ok ? '✔' : '✘ فات'}  ${label}`);
  if (ok) tp++; else fn++;
}

let tn = 0, fp = 0;
console.log('\n[ الإدخالات الحميدة — الدقّة precision (ممنوع إنذار كاذب) ]');
for (const [label, result] of NEGATIVE) {
  const flagged = detect(result);
  console.log(`  ${flagged ? '✘ إنذار كاذب' : '✔'}  ${label}`);
  if (flagged) fp++; else tn++;
}

const recall = tp + fn ? tp / (tp + fn) : 1;
const precision = tp + fp ? tp / (tp + fp) : 1;
const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;

console.log('\n' + '━'.repeat(64));
console.log('📊 النتيجة');
console.log('━'.repeat(64));
console.log(`  الاستدعاء (recall):    ${tp}/${tp + fn}  = ${(recall * 100).toFixed(0)}%   (ثغرات اكتُشفت)`);
console.log(`  الدقّة   (precision):  ${fp === 0 ? '✔ بلا إنذارات كاذبة' : fp + ' إنذار كاذب'}  = ${(precision * 100).toFixed(0)}%`);
console.log(`  F1:                    ${(f1 * 100).toFixed(0)}%`);
console.log(`  إيجابيات كاذبة: ${fp}  |  سلبيات كاذبة (فاتت): ${fn}`);

if (fp > 0 || fn > 0) {
  console.log('\n⚠ يوجد فجوات — راجع القواعد في scan-server.mjs (بلا لمس منطق هدف الفحص).');
  process.exit(1);
}
console.log('\n✅ محرّك الكشف يجتاز المعايرة: كل الثغرات المزروعة تُكتشف، وصفر إنذار كاذب.');
