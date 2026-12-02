#!/usr/bin/env node
/* ------------------------------------------------------------------ */
/* ctf-train.mjs — يدرّب مخ وكيل CTF على آلاف التحديات المولّدة.         */
/*                                                                      */
/* ماذا يفعل (بصدق تام):                                                 */
/*  • يولّد تحديات عبر كل المستويات 1..6 من ctf-dataset.mjs.            */
/*  • يحلّ كلاً منها بـ autoSolve الحتمي (صفر استدعاءات موديل).           */
/*  • يتحقق أنّ كل flag ناتج == الـ flag الصحيح المعروف. أي إجابة        */
/*    خاطئة توقف التدريب فوراً (القاعدة المقدّسة: ممنوع جواب خاطئ).       */
/*  • يراكم "الخبرة": بصمة التحدي → التقنية الرابحة، فيجرّبها الوكيل      */
/*    أولاً مستقبلاً. هذا تسريع حقيقي يَعمّم عبر التحديات المتشابهة؛        */
/*    الـ flag يُعاد حسابه ويُتحقق منه دائماً، فالخبرة لا تلفّق جواباً.    */
/*  • يحفظ المخ المتراكم في data/ctf-memory.json (يُحمَّل عند الإقلاع).   */
/*                                                                      */
/* ما لا يفعله (حتى لا نبالغ): لا "يحفظ الحل" لتحدٍّ عشوائي لن يتكرر؛     */
/* القيمة الحقيقية هي ترتيب التقنيات حسب ما أثبت نجاحه فعلاً.            */
/*                                                                      */
/* الاستخدام:                                                           */
/*   node ctf-train.mjs --count 5000                  (تدريب سريع)       */
/*   node ctf-train.mjs --count 50000 --merge          (يراكم فوق مخ)    */
/*   node ctf-train.mjs --count 2000 --tier 4          (مستوى محدّد)      */
/*   node ctf-train.mjs --count 5000 --out data/ctf-memory.json         */
/* ------------------------------------------------------------------ */

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { generateIndexed } from './ctf-dataset.mjs';
import {
  autoSolve, fingerprintChallenge,
  exportExperience, importExperience, experienceSize, solutionsSize,
} from './ctf-agent.mjs';

function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const k = argv[i].slice(2);
      const v = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
      a[k] = v;
    }
  }
  return a;
}

const a = parseArgs(process.argv.slice(2));
const COUNT = Math.max(1, parseInt(a.count, 10) || 5000);
const SEED = parseInt(a.seed, 10) || 1;
const TIER = a.tier || 'all';
const OUT = a.out || path.join('data', 'ctf-memory.json');
const MERGE = Boolean(a.merge);
const QUIET = Boolean(a.quiet);
// التحليلات العملاقة (rsa-factor في المستويات 5-6) أعداد شبه-أولية صعبة فعلاً
// تصطدم بمهلة التحليل (6–15ث للواحد) وتبقى غير محلولة بصدق. تقنية "rsa" تُتعلَّم
// أصلاً من المستويات الأسرع لنفس الفئة، فتخطّيها يسرّع التدريب بلا أي نقص في المخ.
const SKIP_SLOW = Boolean(a['skip-slow']);
let skipped = 0;
const isSlow = ex => ex.category === 'rsa-factor' && ex.difficulty >= 4;

// Load an existing brain first so training ACCUMULATES rather than resets.
if (MERGE) {
  try {
    importExperience(JSON.parse(await readFile(OUT, 'utf8')));
    console.log(`↺ حُمّل مخ موجود: ${experienceSize()} بصمة، ${solutionsSize()} حل مخزّن.`);
  } catch (e) {
    if (e.code !== 'ENOENT') console.warn('تعذّر تحميل المخ الموجود:', e.message);
  }
}

console.log(`🧠 تدريب على ${COUNT.toLocaleString()} تحدياً — المستوى: ${TIER} — البذرة: ${SEED}`);
console.log('—'.repeat(60));

const perTier = {};        // tier -> { total, solved }
const perCategory = {};    // category -> { total, solved }
const perFingerprint = {}; // fp -> { total, solved }
let solved = 0;
const wrong = [];          // أي إجابة خاطئة (يجب أن تبقى فارغة)
let elapsedSolveMs = 0;

const t0 = Date.now();
for (let i = 0; i < COUNT; i++) {
  const ex = generateIndexed(i, SEED, TIER);
  if (SKIP_SLOW && isSlow(ex)) { skipped++; continue; }
  const tier = ex.difficulty;
  const cat = ex.category;
  const fp = fingerprintChallenge(ex.challenge, null);

  perTier[tier] = perTier[tier] || { total: 0, solved: 0, label: ex.difficultyLabel };
  perCategory[cat] = perCategory[cat] || { total: 0, solved: 0 };
  perFingerprint[fp] = perFingerprint[fp] || { total: 0, solved: 0 };
  perTier[tier].total++; perCategory[cat].total++; perFingerprint[fp].total++;

  const s = Date.now();
  const r = autoSolve({ data: ex.challenge, flagFormat: ex.flagFormat });
  elapsedSolveMs += Date.now() - s;

  if (r.solved) {
    // القاعدة المقدّسة: لو حلّ لكن الـ flag لا يطابق الصحيح → جواب خاطئ، نوقف.
    if (r.flag !== ex.flag) {
      wrong.push({ id: ex.id, category: cat, tier, expected: ex.flag, got: r.flag, method: r.method });
    } else {
      solved++; perTier[tier].solved++; perCategory[cat].solved++; perFingerprint[fp].solved++;
    }
  }

  if (!QUIET && (i + 1) % 2000 === 0) {
    process.stderr.write(`… ${(i + 1).toLocaleString()}/${COUNT.toLocaleString()} — حُلّ ${solved.toLocaleString()} (${((solved / (i + 1)) * 100).toFixed(1)}%)\n`);
  }

  // توقّف فوري عند أول جواب خاطئ — نزاهة قبل أي معدل حل.
  if (wrong.length) break;
}
const totalMs = Date.now() - t0;

console.log('—'.repeat(60));

if (wrong.length) {
  console.error('\n❌❌ توقّف التدريب: إجابة خاطئة (ممنوع منعاً باتاً) ❌❌');
  for (const w of wrong.slice(0, 10)) {
    console.error(`  [${w.id}] ${w.category} t${w.tier} — المتوقّع ${w.expected} لكن الناتج ${w.got} عبر ${w.method}`);
  }
  console.error('\nلم يُحفظ المخ. يجب إصلاح المُحلّل قبل التدريب.');
  process.exit(1);
}

// النزاهة محفوظة → احفظ المخ المتراكم.
await mkdir(path.dirname(path.resolve(OUT)), { recursive: true });
await writeFile(OUT, JSON.stringify(exportExperience()), { mode: 0o600 });

// تقرير
const pct = (s, t) => t ? ((s / t) * 100).toFixed(1) + '%' : '—';
const attempted = COUNT - skipped;
console.log(`\n📊 النتيجة — ${solved.toLocaleString()}/${attempted.toLocaleString()} محلولة (${pct(solved, attempted)})، ${wrong.length} خاطئة${skipped ? ` — تُخطّي ${skipped.toLocaleString()} (تحليل عملاق بطيء)` : ''}`);
console.log(`⏱  زمن الحل الإجمالي: ${(elapsedSolveMs / 1000).toFixed(1)}ث — متوسط ${(elapsedSolveMs / COUNT).toFixed(2)}ms/تحدٍّ — الكلي ${(totalMs / 1000).toFixed(1)}ث`);

console.log('\nبحسب المستوى:');
for (const t of Object.keys(perTier).sort()) {
  const x = perTier[t];
  console.log(`  مستوى ${t} (${x.label}): ${x.solved}/${x.total}  ${pct(x.solved, x.total)}`);
}
console.log('\nبحسب الفئة:');
for (const c of Object.keys(perCategory).sort()) {
  const x = perCategory[c];
  console.log(`  ${c.padEnd(18)} ${String(x.solved).padStart(6)}/${String(x.total).padEnd(6)} ${pct(x.solved, x.total)}`);
}

console.log(`\n🧠 المخ بعد التدريب: ${experienceSize()} بصمة تحدٍّ، ${solutionsSize()} حل مخزّن.`);
console.log(`💾 حُفظ في: ${path.resolve(OUT)}`);
console.log('\nالوكيل سيحمّل هذا المخ عند الإقلاع ويجرّب التقنية المُثبتة أولاً لكل بصمة.');
