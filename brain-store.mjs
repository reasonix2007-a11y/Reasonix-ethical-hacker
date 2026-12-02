/* ------------------------------------------------------------------ */
/* brain-store.mjs — التخزين الدائم لتعلّم الوكيلين على Postgres.        */
/*                                                                      */
/* الهدف: قاعدة بيانات حقيقية تتراكم فيها معرفة المنصّة وتتحسّن مع كل     */
/* استعمال — مخ وكيل CTF (خبرة + حلول + أدوات متعلّمة)، نتائج الفحوصات    */
/* المصرَّح بها، وبيانات الاعتماد المستخرَجة من تحديات/أهداف مخوَّلة.      */
/*                                                                      */
/* خلفيتان: Postgres إن وُجد DATABASE_URL (على Railway)، وإلا ملف JSON   */
/* محلي (لا يتعطّل التطوير بلا قاعدة). كل الكتابة آمنة بمعاملات مُعلَّمة.  */
/*                                                                      */
/* حدٌّ صادق: نخزّن فقط ما نتج عن فحص داخل نطاق مصرَّح به (تبقى بوابة      */
/* النطاق/الموافقة في scan-server.mjs هي الحكم) — لا نجمع حسابات أو      */
/* قواعد بيانات من أهداف غير مخوّلة.                                      */
/* ------------------------------------------------------------------ */

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';

const DATABASE_URL = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
const FILE_FALLBACK = process.env.REASONIX_BRAIN_FILE ||
  path.join(process.env.REASONIX_DATA_DIR ? path.resolve(process.env.REASONIX_DATA_DIR) : path.join(process.cwd(), 'data'), 'ctf-memory.json');

let pool = null;
let initPromise = null;

export function isPostgres() { return Boolean(DATABASE_URL); }
export function backendName() { return DATABASE_URL ? 'postgres' : 'file'; }

function sslOption() {
  // شبكة Railway الداخلية (*.railway.internal) لا تحتاج SSL؛ أي مضيف عام يحتاجه.
  try {
    const u = new URL(DATABASE_URL);
    if (/\.railway\.internal$/i.test(u.hostname) || u.hostname === 'localhost' || u.hostname === '127.0.0.1') return false;
  } catch { /* ignore */ }
  return { rejectUnauthorized: false };
}

async function getPool() {
  if (!DATABASE_URL) return null;
  if (pool) return pool;
  const pg = (await import('pg')).default;
  pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4, ssl: sslOption(), connectionTimeoutMillis: 8000, idleTimeoutMillis: 30000 });
  pool.on('error', e => console.warn('brain-store pool error:', e.message));
  return pool;
}

// تهيئة الجداول مرّة واحدة (idempotent).
async function ensureSchema() {
  if (!DATABASE_URL) return;
  if (initPromise) return initPromise;
  initPromise = (async () => {
    const p = await getPool();
    await p.query(`
      CREATE TABLE IF NOT EXISTS reasonix_brain (
        id          int PRIMARY KEY,
        data        jsonb NOT NULL,
        updated_at  timestamptz NOT NULL DEFAULT now()
      );
      CREATE TABLE IF NOT EXISTS scan_findings (
        tenant      text NOT NULL DEFAULT '',
        target      text NOT NULL,
        finding_key text NOT NULL,
        severity    text,
        title       text,
        first_seen  timestamptz NOT NULL DEFAULT now(),
        last_seen   timestamptz NOT NULL DEFAULT now(),
        seen_count  int NOT NULL DEFAULT 1,
        PRIMARY KEY (tenant, target, finding_key)
      );
      CREATE TABLE IF NOT EXISTS recovered_credentials (
        source      text NOT NULL,
        username    text NOT NULL DEFAULT '',
        password    text NOT NULL DEFAULT '',
        proof       text,
        created_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (source, username, password)
      );
    `);
  })();
  return initPromise;
}

/* ---------------- مخ وكيل CTF (blob JSON) ---------------- */

export async function loadBrain() {
  if (DATABASE_URL) {
    try {
      await ensureSchema();
      const p = await getPool();
      const r = await p.query('SELECT data FROM reasonix_brain WHERE id = 1');
      if (r.rows.length) return r.rows[0].data;
      // أول تشغيل: رحّل من ملف محلي إن وُجد (هجرة لمرّة واحدة).
      const fromFile = await readFileBrain();
      if (fromFile) { await saveBrain(fromFile); return fromFile; }
      return null;
    } catch (e) { console.warn('loadBrain (postgres) failed, falling back to file:', e.message); }
  }
  return readFileBrain();
}

export async function saveBrain(obj) {
  if (!obj || typeof obj !== 'object') return false;
  if (DATABASE_URL) {
    try {
      await ensureSchema();
      const p = await getPool();
      await p.query(
        `INSERT INTO reasonix_brain (id, data, updated_at) VALUES (1, $1, now())
         ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
        [obj]);
      return true;
    } catch (e) { console.warn('saveBrain (postgres) failed, writing file instead:', e.message); }
  }
  return writeFileBrain(obj);
}

async function readFileBrain() {
  try { return JSON.parse(await readFile(FILE_FALLBACK, 'utf8')); }
  catch (e) { if (e.code !== 'ENOENT') console.warn('brain file read skipped:', e.message); return null; }
}
async function writeFileBrain(obj) {
  try { await mkdir(path.dirname(FILE_FALLBACK), { recursive: true }); await writeFile(FILE_FALLBACK, JSON.stringify(obj), { mode: 0o600 }); return true; }
  catch (e) { console.warn('brain file write failed:', e.message); return false; }
}

/* ---------------- نتائج الفحوصات المصرَّح بها (تعلّم تراكمي) ---------------- */
// تُستدعى بعد فحص داخل النطاق المصرَّح. كل اكتشاف يُدمج (seen_count++ / last_seen)
// فتتراكم خريطة ما تكتشفه المنصّة عبر الزمن — أساس التحسّن الذاتي والمقارنة.
export async function recordScanFindings(tenant, target, findings = []) {
  if (!DATABASE_URL || !target || !Array.isArray(findings) || !findings.length) return 0;
  try {
    await ensureSchema();
    const p = await getPool();
    let n = 0;
    for (const f of findings) {
      const key = String(f?.k || f?.key || '').slice(0, 300);
      if (!key) continue;
      await p.query(
        `INSERT INTO scan_findings (tenant, target, finding_key, severity, title)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant, target, finding_key)
         DO UPDATE SET last_seen = now(), seen_count = scan_findings.seen_count + 1,
                       severity = EXCLUDED.severity, title = EXCLUDED.title`,
        [String(tenant || '').slice(0, 120), String(target).slice(0, 300), key,
         String(f?.sev || f?.severity || '').slice(0, 20), String(f?.title || '').slice(0, 500)]);
      n++;
    }
    return n;
  } catch (e) { console.warn('recordScanFindings failed:', e.message); return 0; }
}

/* ---------------- بيانات الاعتماد المستخرَجة (CTF / أهداف مخوّلة) ---------------- */
export async function recordCredentials(source, creds = []) {
  if (!DATABASE_URL || !source || !Array.isArray(creds) || !creds.length) return 0;
  try {
    await ensureSchema();
    const p = await getPool();
    let n = 0;
    for (const c of creds) {
      if (c?.password == null && c?.username == null) continue;
      await p.query(
        `INSERT INTO recovered_credentials (source, username, password, proof)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (source, username, password) DO NOTHING`,
        [String(source).slice(0, 300), String(c.username ?? '').slice(0, 200),
         String(c.password ?? '').slice(0, 200), String(c.proof ?? '').slice(0, 300)]);
      n++;
    }
    return n;
  } catch (e) { console.warn('recordCredentials failed:', e.message); return 0; }
}

/* ---------------- إحصاءات (للوحة/التقارير) ---------------- */
export async function stats() {
  if (!DATABASE_URL) return { backend: 'file' };
  try {
    await ensureSchema();
    const p = await getPool();
    const [brain, findings, creds] = await Promise.all([
      p.query('SELECT updated_at FROM reasonix_brain WHERE id = 1'),
      p.query('SELECT count(*)::int AS n, count(DISTINCT target)::int AS targets FROM scan_findings'),
      p.query('SELECT count(*)::int AS n FROM recovered_credentials'),
    ]);
    return {
      backend: 'postgres',
      brainUpdatedAt: brain.rows[0]?.updated_at || null,
      scanFindings: findings.rows[0]?.n || 0,
      scanTargets: findings.rows[0]?.targets || 0,
      credentials: creds.rows[0]?.n || 0,
    };
  } catch (e) { return { backend: 'postgres', error: e.message }; }
}

export async function close() { if (pool) { try { await pool.end(); } catch { /* ignore */ } pool = null; } }
