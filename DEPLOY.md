# نشر Reasonix على Railway (Docker + Kali Linux)

هذا المشروع يُبنى كحاوية Docker مبنية على **Kali Linux** (`kalilinux/kali-rolling`)
مع Node.js مثبّت فوقها، وتحتوي أدوات الفحص من مستودعات كالي الرسمية. يُنشر على
Railway والبناء يتم على سيرفرات Railway.

> Railway منصّة حاويات **لينكس فقط**: لا يوجد Windows CMD ولا WSL. الأدوات الرسومية
> (Burp، Maltego، Vega، IDA)، وأدوات ويندوز (x64dbg)، وأدوات اللاسلكي التي تحتاج
> محوّلاً فيزيائياً (aircrack، wifite، reaver)، والأدوات التجارية المرخّصة
> (Nessus، Qualys، Burp Pro) **لا يمكن تشغيلها هنا** ولم تُثبّت.

## 1) المتطلبات
- حساب GitHub: `reasonix2007-a11y` (لرفع الكود).
- حساب Railway (مربوط بنفس بريد GitHub يسهّل الربط).

## 2) رفع الكود إلى GitHub
المستودع: `reasonix2007-a11y/Reasonix-ethical-hacker` (الفرع `main`). كل دفع (push) إلى
`main` يعيد البناء والنشر تلقائياً إذا كانت خدمة Railway مربوطة بالمستودع.

## 3) إنشاء المشروع على Railway
1. New Project → Deploy from GitHub repo → اختر مستودع `Reasonix-ethical-hacker`.
2. Railway يقرأ `railway.json` ويبني عبر `Dockerfile` تلقائيًا.
3. Settings → Networking → **Generate Domain** للحصول على رابط عام.

## 4) المتغيّرات (Variables / Secrets) — إلزامية
في Railway: Service → Variables، أضف:

| المتغيّر | القيمة | إلزامي |
|---|---|---|
| `REASONIX_DATA_KEY` | مفتاح عشوائي 64 hex (مولّد أدناه) | ✅ |
| `REASONIX_TENANT_ID` | معرّف المؤسسة، مثل `your-org` | ✅ (الإنتاج) |
| `REASONIX_ALLOWED_DOMAINS` | النطاقات المصرّح بفحصها، مثل `example.com,example.org` | ✅ (الإنتاج) |
| `AI_API_KEY` | مفتاح AI على مستوى الخادم (يُستخدم عند عدم إدخال المستخدم مفتاحه) | اختياري |
| `REASONIX_ANTHROPIC_MODEL` / `REASONIX_GEMINI_MODEL` / `REASONIX_OPENAI_MODEL` | تغيير نموذج الوكيل الذكي (الافتراضي `claude-opus-5-5` / `gemini-flash-latest` / `gpt-4o-mini`) | اختياري |
| `REASONIX_TOOL_TIMEOUT_SCALE` | مضاعف مهلة الأدوات (الافتراضي `1`؛ `0` يلغي الحد) | اختياري |
| `REASONIX_SQLMAP_API_USERNAME` / `REASONIX_SQLMAP_API_PASSWORD` | بيانات دخول sqlmapapi؛ إن لم تُضبط تولّدها الحاوية تلقائياً عند كل تشغيل | اختياري |
| `REASONIX_ZAP_API_KEY` | مفتاح عشوائي لتفعيل ZAP daemon (يستهلك ذاكرة كبيرة) | اختياري |
| `REASONIX_TRUSTED_PROXY_IPS` | IP بروكسي Railway إن لزم تسجيل IP العميل | اختياري |
| `PORT` | يضبطه Railway تلقائيًا — لا تضعه يدويًا | — |

Railway يحقن `PORT` تلقائيًا؛ السيرفر يستمع عليه ويربط `0.0.0.0` في الإنتاج.

## 5) تخزين دائم (Persistent Volume)
بيانات المستخدمين المشفّرة تُكتب في `/app/data`. أضف Volume على Railway بنقطة
تثبيت `/app/data` حتى لا تُمسح البيانات عند إعادة النشر.

## 6) ملاحظات حول الحجم والبناء
الحاوية تثبّت قائمة منتقاة صراحةً من أدوات كالي سطر الأوامر (بدل حزم `kali-tools-*`
الضخمة): metasploit، exploitdb (searchsploit)، nmap، nikto، sqlmap، wpscan، hydra، john،
radare2، binwalk، tshark، OWASP ZAP وغيرها، إضافة إلى أدوات Go مبنية حديثاً (nuclei، httpx،
subfinder، katana، dnsx، naabu، gobuster، ffuf، amass، dalfox...) وأدوات pipx وأدوات فحص
الاعتماديات (trivy، grype، gitleaks، trufflehog، semgrep، checkov).

الحجم كبير (عدة GB). ملاحظات مهمة:
- كل تثبيت أداة **متسامح مع الفشل** (`|| echo FAILED`): فشل حزمة واحدة يُسجَّل في
  سجلّ البناء ولا يُجهض الصورة؛ الأداة المفقودة تبقى ظاهرة كـ"غير مثبتة" في الواجهة.
- الأعطال الصلبة الوحيدة التي تُفشل البناء: طبقة apt الأساسية، تثبيت Node، `npm ci`،
  أو **تجاوز مهلة/سقف خطة Railway**. راقب سجلّ البناء في لوحة Railway.
- `docker-entrypoint.sh` يشغّل sqlmapapi على `127.0.0.1:8775` ببيانات دخول Basic Auth
  (يولّدها تلقائياً إن لم تُضبط)، ويشغّل ZAP فقط عند ضبط `REASONIX_ZAP_API_KEY`.
- MobSF غير مضمّن في الصورة (حجمه يتجاوز حدود البناء)؛ شغّله كخدمة منفصلة واضبط
  `MOBSF_URL` و `MOBSF_API_KEY` إن احتجته.
- في الإنتاج تعمل الأدوات الخارجية فقط إذا كان الهدف يُحل إلى عناوين IP عامة، وكل أداة
  لها مهلة قصوى (تتضاعف في النمط العميق) مع الاحتفاظ بالنتائج الجزئية.

## 6.1) ما لا يعمل على Railway (مقصود)
- أدوات رسومية GUI: Burp، Vega، Maltego، Cutter، IDA.
- أدوات ويندوز: x64dbg.
- أدوات لاسلكي تحتاج محوّل شبكة فيزيائي: aircrack-ng، wifite، reaver، kismet، bettercap.
- خدمات تجارية مرخّصة أو تحتاج مفاتيح حساب: Nessus، Qualys، Burp Pro، Shodan، Censys، Snyk.

## 7) ضوابط التفويض
في الإنتاج، الفحوصات مرفوضة حتى يُضبط `REASONIX_TENANT_ID` و
`REASONIX_ALLOWED_DOMAINS`. لا تفحص إلا أصولًا تملك تفويضًا كتابيًا بفحصها.
