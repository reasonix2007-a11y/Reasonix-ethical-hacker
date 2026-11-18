<p align="center">
  <img src="reasonix-logo.svg" alt="Reasonix Ethical Hacker" width="420">
</p>

<h1 align="center">Reasonix Ethical Hacker</h1>

<p align="center">
  منصة فحص أمني أخلاقي للمواقع والملفات، مع وكيل ذكاء اصطناعي يحلل الأدلة الحقيقية.<br>
  An ethical security-assessment platform for websites and files, with an AI agent that analyzes real scan evidence.
</p>

> [!WARNING]
> **للاستخدام المصرّح به فقط.** افحص فقط أنظمة تملكها أو لديك تفويض خطي صريح من مالكها
> لاختبارها. الفحص دون تفويض قد يعرّضك للمساءلة القانونية. المنصة تفرض قائمة سماح خادمية
> وموافقة قانونية مسجلة قبل أي فحص.
>
> **Authorized use only.** Scan only systems you own or have explicit written permission to test.

---

## ما الذي تقدمه المنصة؟

| الميزة | الوصف |
|---|---|
| **فحص سريع (بدون تسجيل)** | Nmap (منافذ وخدمات + سكربتات NSE الآمنة) و sqlmap (Boolean/Error/Union بدون استخراج بيانات)، ضمن قائمة السماح وبحد معدل لكل IP. |
| **فحص كامل وعميق** | محرك HTTP/TLS/DNS داخلي، زاحف ذاتي من نفس الأصل، ثم أدوات Kali الحقيقية: Nmap، Nikto، Nuclei، WhatWeb، Gobuster، ffuf، wfuzz، testssl.sh، sslscan، wafw00f، httpx، subfinder، amass، Wapiti، **dalfox (XSS حقيقي)** وغيرها، مع تكامل اختياري لـ SQLmap API و OWASP ZAP. |
| **استخراج بيانات كإثبات (CTF/مصرّح)** | في النمط العميق وبعد تأكيد صريح منفصل: عند تأكيد حقن SQL يستخرج sqlmap عيّنة حقيقية محدودة (حتى 3 صفوف) لإثبات الخطورة، تُعرض بلوحة غير قابلة للنسخ وتُسجَّل في سجل التدقيق. لا يعمل أبداً في الفحص السريع المجهول. |
| **الوكيل الأمني بالذكاء الاصطناعي** | يشغّل فحصاً حقيقياً للهدف أولاً، ثم يرسل ملخص النتائج والأدلة لمزود AI (OpenAI أو Gemini أو Anthropic بمفتاحك) ليكتب تقريراً: ملخص تنفيذي، جدول ثغرات، خطة إصلاح، وأوامر تحقق. لا يختلق نتائج غير موجودة. |
| **تحليل الملفات والمستودعات** | تحليل ساكن محلي للملفات المرفوعة (أسرار مكشوفة، أنماط خطرة، APK/ملفات تنفيذية) دون تشغيل الملف. |
| **تقارير** | لوحة نتائج مع CWE و CVSS والأدلة وخطوات الإصلاح، تصدير JSON و SARIF، وتقرير قابل للطباعة. |
| **أمان المنصة نفسها** | حسابات مشفرة AES-256-GCM، سجل تدقيق مشفر ومترابط ببصمات HMAC، موافقة قانونية لكل فحص، CSP بـ nonce، حماية CSRF، وخادم فحص على loopback فقط. |

## البنية

```text
المتصفح ──► serve.mjs  (الواجهة + الحسابات + الوكيل الذكي + بروكسي موقّع)
                │  HMAC-signed identity
                ▼
           scan-server.mjs (127.0.0.1 فقط)  ──► أدوات Kali / sqlmapapi / ZAP
                │
                └── scan-integrations.mjs (تحليل Nmap XML و SQLmap/ZAP APIs)
```

| الملف | الدور |
|---|---|
| `serve.mjs` | خادم الواجهة: الصفحات، التسجيل/الدخول، مفاتيح AI، وتمرير طلبات الفحص الموقّعة. |
| `scan-server.mjs` | محرك الفحص: النطاق والموافقة، الفحوصات الداخلية، تشغيل الأدوات، سجل التدقيق. |
| `ai-agent.mjs` | الوكيل الأمني: طلبات OpenAI / Gemini / Anthropic وتأسيس الإجابة على نتائج الفحص. |
| `index.html` · `landing.html` | التطبيق والصفحة التعريفية (عربي/إنجليزي، وضع داكن/فاتح). |
| `Dockerfile` · `docker-entrypoint.sh` | صورة Kali Linux مع الأدوات، وتشغيل sqlmapapi و ZAP على loopback. |

## التشغيل محلياً

المتطلبات: **Node.js 20 أو أحدث** (الإصدار 24 موصى به). الأدوات الخارجية اختيارية؛ ما لا يكون مثبتاً يظهر بحالته "غير مثبت" ولا تُختلق نتائجه.

```bash
npm ci

# 1) مفتاح تشفير خاص (64 حرف hex) — احتفظ به بأمان (يعمل في bash و PowerShell)
node -e "require('fs').writeFileSync('.env', 'REASONIX_DATA_KEY=' + require('crypto').randomBytes(32).toString('hex') + '\n')"

# 2) قائمة الأهداف المسموح بفحصها
cp config.example.json config.json   # ثم أضف نطاقاتك المصرّح بها إلى allowedTargets

# 3) التشغيل
npm start                            # http://127.0.0.1:5500
```

- في وضع التطوير تُقبل الأهداف المحلية (`localhost` و `127.x` والشبكات الخاصة) للتجربة.
- `npm run tools:check` يعرض الأدوات المثبتة فعلياً على جهازك.

### أهداف تدريب محلية (مصابة عمداً)

```bash
node demo-vuln-target.mjs                                        # http://127.0.0.1:9999
REASONIX_ENABLE_VULNERABLE_DEMO=true node vulnerable-site.mjs    # http://127.0.0.1:8899
# PowerShell: $env:REASONIX_ENABLE_VULNERABLE_DEMO='true'; node vulnerable-site.mjs
```

كلاهما يرتبط بـ `127.0.0.1` فقط وكل بياناته وهمية. جرّب مثلاً الفحص السريع على
`http://127.0.0.1:9999/product?id=1` ليؤكد sqlmap حقن Boolean-based. لا تشغّلهما على خادم مشترك.

## تفعيل الوكيل الذكي

1. سجّل الدخول ← **الإعدادات** ← اختر المزود وأدخل مفتاح API الخاص بك (يُحفظ مشفراً في حسابك).
2. أدخل الهدف في شاشة الفحص واضغط **تشغيل الوكيل**: يشغّل فحصاً حقيقياً (مع الموافقة والتأكيد)، ثم يحلل النتائج.
3. يمكنك بعدها سؤاله عن أي نتيجة في شاشة المساعد.

| المزود | النموذج الافتراضي | تغييره عبر |
|---|---|---|
| Anthropic | `claude-opus-5-5` | `REASONIX_ANTHROPIC_MODEL` |
| Google Gemini | `gemini-flash-latest` | `REASONIX_GEMINI_MODEL` |
| OpenAI | `gpt-4o-mini` | `REASONIX_OPENAI_MODEL` |

ما يُرسل للمزود: سؤالك، آخر رسائل المحادثة، وملخص محدود لنتائج الفحص الحالي (العنوان، الخطورة، CWE، المسار، ومقتطفات الأدلة). بدون مفتاح يعمل مساعد محلي مبني على قاعدة المعرفة.

## متغيرات البيئة

| المتغير | الوصف |
|---|---|
| `REASONIX_DATA_KEY` | **إلزامي.** مفتاح 64 hex لتشفير الحسابات وسجل التدقيق. فقدانه يعني فقدان البيانات. |
| `REASONIX_TENANT_ID` | معرّف المؤسسة. **إلزامي في الإنتاج** وإلا تُرفض كل الفحوصات. |
| `REASONIX_ALLOWED_DOMAINS` | النطاقات المسموح بفحصها (مفصولة بفواصل) عند غياب `config.json`. **إلزامي في الإنتاج.** |
| `REASONIX_CONFIG_PATH` | مسار بديل لملف `config.json`. |
| `AI_API_KEY` | مفتاح AI على مستوى الخادم يُستخدم عند عدم وجود مفتاح في حساب المستخدم (اختياري). |
| `REASONIX_TOOL_TIMEOUT_SCALE` | مضاعف المهلة لكل أداة (الافتراضي `1`، والنمط العميق يضاعفها؛ `0` يلغي الحد). |
| `REASONIX_SQLMAP_API_URL` · `_USERNAME` · `_PASSWORD` | تكامل SQLmap API (داخل الحاوية تُولَّد بيانات الدخول تلقائياً). |
| `REASONIX_ZAP_API_URL` · `REASONIX_ZAP_API_KEY` | تكامل OWASP ZAP (يبدأ داخل الحاوية فقط عند ضبط المفتاح). |
| `REASONIX_TRUSTED_PROXY_IPS` | عناوين البروكسي الموثوقة لتسجيل IP العميل الحقيقي. |
| `PORT` · `HOST` · `NODE_ENV` | إعدادات الخادم (Railway يضبط `PORT` تلقائياً). |

قالب جاهز في [`.env.example`](.env.example).

## النشر

الصورة مبنية على **Kali Linux** وتُنشر على Railway أو أي منصة Docker. التفاصيل الكاملة
(المتغيرات، التخزين الدائم، حدود المنصة) في [DEPLOY.md](DEPLOY.md).

```bash
docker build -t reasonix .
docker run -p 5500:5500 -e REASONIX_DATA_KEY=... -e REASONIX_TENANT_ID=my-org \
  -e REASONIX_ALLOWED_DOMAINS=example.com -v reasonix-data:/app/data reasonix
```

في الإنتاج تعمل الأدوات الخارجية فقط إذا كان الهدف يُحل إلى عناوين IP عامة (حماية من SSRF للشبكة الداخلية).

## الاختبارات

```bash
npm test
```

تغطي: سلامة سكربتات الواجهة، النطاق والموافقة، المصادقة، جودة النتائج وتقليل الإيجابيات الكاذبة،
تكاملات Nmap/SQLmap/ZAP، سجل التدقيق المشفر، طلبات الوكيل الذكي لكل مزود، والفحص السريع.

## الأمان والامتثال

راجع [SECURITY-OPERATIONS.md](SECURITY-OPERATIONS.md) لتفاصيل نموذج التفويض، سجل التدقيق، حدود
الأدلة، وتفسير التقارير. التقرير الآلي ليس اختبار اختراق بشري كامل، ويحتاج مراجعة خبير قبل اعتماد الإصلاحات.

---

## English summary

**Reasonix Ethical Hacker** is a bilingual (Arabic/English) security-assessment platform:

- **Quick scan** (no sign-in): Nmap + bounded, non-extractive sqlmap, restricted to the server-side allowlist and rate-limited.
- **Full / Deep scan**: built-in HTTP/TLS/DNS probes, a same-origin crawler, and real Kali tools (Nmap, Nikto, Nuclei, WhatWeb, Gobuster, ffuf, testssl.sh, sslscan, wafw00f, httpx, subfinder, amass, Wapiti…), with optional SQLmap API and OWASP ZAP (passive) integrations.
- **AI security agent**: runs a real scan first, then sends a bounded summary of the actual findings to OpenAI, Gemini or Anthropic (your own key) for an executive summary, vulnerability table, remediation plan and verification commands. It never invents results that are not in the data.
- **Platform security**: AES-256-GCM encrypted accounts, an encrypted HMAC-chained audit log, per-scan legal consent, tenant allowlist, nonce-based CSP, and a loopback-only scanner.

Run locally with Node.js 20+: `npm ci`, write a 64-hex `REASONIX_DATA_KEY` to `.env` (command above), copy `config.example.json` to `config.json` with your authorized targets, then `npm start` (http://127.0.0.1:5500). Deploy with the Kali-based `Dockerfile` (see [DEPLOY.md](DEPLOY.md)). Run `npm test` for the full QA suite.
