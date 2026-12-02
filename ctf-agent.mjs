// Reasonix CTF Agent — an agentic loop that actually solves CTF challenges on
// authorized targets. The AI model only decides WHICH tool to run next; every
// tool here is deterministic and executed server-side against real data, and a
// flag is only ever reported when it (a) matches the required flag format and
// (b) literally appears in evidence the agent collected. The agent never invents
// a flag. Crypto/Encoding coverage is deep and deterministic: auto multi-layer
// decoder; RSA (factor/Fermat/Pollard-rho, Wiener, small-e cube root, common
// modulus, common factor, Håstad); MT19937 state recovery; XOR (single-byte,
// repeating-key, crib-drag, known-plaintext); Vigenère & Affine; JWT (alg=none,
// weak-secret brute); hash dictionary cracking. Web uses real HTTP + scanner.
// Each tool says honestly when it cannot proceed; Reversing-Pwn remains
// best-effort static analysis only (no emulation), and we say so.

import zlib from 'node:zlib';
import { Buffer } from 'node:buffer';
import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import vm from 'node:vm';

export const CTF_MAX_STEPS_DEFAULT = 14;
export const CTF_MAX_STEPS_CAP = 24;
// "Unlimited" mode still needs a hard ceiling + wall-clock + stagnation guards so a
// stuck model can't loop forever (and burn a rate-limited key). These bound it.
export const CTF_MAX_STEPS_HARD = 300;
export const CTF_UNLIMITED_MS = 8 * 60_000;
const HTTP_TIMEOUT_MS = 20_000;
const HTTP_MAX_BODY = 200_000;          // bytes of a fetched body we keep
const EVIDENCE_CAP = 400_000;           // total evidence kept for the honesty gate
const OBS_TEXT_CAP = 6_000;             // chars of a single observation shown to the model
export const CTF_FILE_MAX_BYTES = 6 * 1024 * 1024;

/* ------------------------------------------------------------------ */
/* Flag-format handling                                                */
/* ------------------------------------------------------------------ */

// Turn the user's "flag format" into a RegExp. Accepts a raw regex, a template
// with "..." as the body placeholder, or a plain prefix. Falls back to common
// CTF wrappers. Always case-sensitive unless the user writes a regex of their own.
export function buildFlagRegex(format) {
  const raw = String(format || '').trim();
  if (!raw) return /(?:flag|FLAG|ctf|CTF|HTB|htb|key|KEY|picoCTF)\{[^}\r\n]{1,256}\}/;
  // Looks like a hand-written regex → use as-is (guard against catastrophic input length).
  if (/[\\(\[]|\.\*|\.\+|\[\^/.test(raw) && raw.length <= 300) {
    try { return new RegExp(raw); } catch { /* fall through to template handling */ }
  }
  // A full wrapper like "CTF{A_B_C}", "CTF{...}", "flag{xxx}" — whatever is inside the
  // braces is a PLACEHOLDER, not literal text. Match the prefix + any flag body. (This
  // is the common case; without it "A_B_C" was required literally and real flags were
  // rejected even when correctly recovered.)
  const wrap = raw.match(/^([A-Za-z0-9_][A-Za-z0-9_-]{0,30})\{.+\}$/);
  if (wrap) {
    const prefix = wrap[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`${prefix}\\{[^}\\r\\n]{1,256}\\}`);
  }
  let source = raw.slice(0, 200);
  const hasBody = /\.\.\.|\{\s*\}|\*/.test(source);
  // Escape every regex metachar, then re-open the body placeholder.
  source = source.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (hasBody) {
    source = source.replace(/\\\.\\\.\\\./g, '[^}\\r\\n]{1,256}')  // "..."
                   .replace(/\\\{\\\}/g, '{[^}\\r\\n]{1,256}}')     // "{}"
                   .replace(/\\\*/g, '[^}\\r\\n]{1,256}');          // "*"
  } else if (/\\\{[^{}]*$/.test(source) || /\{\s*$/.test(raw)) {
    // A bare "prefix{" → match to the closing brace.
    source = source.replace(/\\\{\s*$/, '\\{[^}\\r\\n]{1,256}\\}');
  } else {
    // A bare prefix with no braces → assume prefix{...}.
    source = `${source}\\{[^}\\r\\n]{1,256}\\}`;
  }
  try { return new RegExp(source); } catch { return /(?:flag|FLAG|ctf|CTF)\{[^}\r\n]{1,256}\}/; }
}

// A real flag is printable ASCII (no control bytes). This single guard kills a whole
// class of false positives — e.g. a crib-drag/XOR decryption that merely STARTS with
// the flag prefix but is garbage after it. Correctness rule: never report such a flag.
const isPrintableFlag = s => typeof s === 'string' && /^[\x20-\x7e]+$/.test(s);
export function findFlag(text, flagRegex) {
  if (typeof text !== 'string' || !text) return null;
  const global = flagRegex.global;
  flagRegex.lastIndex = 0;
  if (global) {
    let m; while ((m = flagRegex.exec(text))) { if (isPrintableFlag(m[0])) { flagRegex.lastIndex = 0; return m[0]; } if (m.index === flagRegex.lastIndex) flagRegex.lastIndex++; }
    flagRegex.lastIndex = 0; return null;
  }
  const match = flagRegex.exec(text);
  flagRegex.lastIndex = 0;
  return match && isPrintableFlag(match[0]) ? match[0] : null;
}

/* ------------------------------------------------------------------ */
/* Deterministic decoders (crypto / encoding category)                */
/* ------------------------------------------------------------------ */

const SCHEME_LIST = ['base64', 'base64url', 'base32', 'base58', 'base62', 'hex', 'url', 'rot13', 'rot47', 'atbash',
  'binary', 'decimal', 'morse', 'reverse', 'gzip', 'zlib', 'ascii85', 'utf16', 'qp', 'html'];

const MORSE = {
  '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F','--.':'G','....':'H','..':'I',
  '.---':'J','-.-':'K','.-..':'L','--':'M','-.':'N','---':'O','.--.':'P','--.-':'Q','.-.':'R',
  '...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X','-.--':'Y','--..':'Z',
  '-----':'0','.----':'1','..---':'2','...--':'3','....-':'4','.....':'5','-....':'6',
  '--...':'7','---..':'8','----.':'9','.-.-.-':'.','--..--':',','..--..':'?','-..-.':'/',
};

function rotN(text, n) {
  return text.replace(/[a-z]/g, c => String.fromCharCode((c.charCodeAt(0) - 97 + n) % 26 + 97))
             .replace(/[A-Z]/g, c => String.fromCharCode((c.charCodeAt(0) - 65 + n) % 26 + 65));
}

function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(input).toUpperCase().replace(/=+$/,'').replace(/\s+/g,'');
  let bits = 0, value = 0; const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error(`حرف Base32 غير صالح: ${ch}`);
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((value >> bits) & 0xff); }
  }
  return Buffer.from(out);
}

function base58Decode(input) {
  const AL = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const str = String(input).trim();
  const bytes = [0];
  for (const ch of str) {
    const val = AL.indexOf(ch);
    if (val < 0) throw new Error(`حرف Base58 غير صالح: ${ch}`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry & 0xff; carry >>= 8; }
    while (carry) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  for (const ch of str) { if (ch === '1') bytes.push(0); else break; }
  return Buffer.from(bytes.reverse());
}

function base62Decode(input) {
  const AL = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  const s = String(input).trim(); let x = 0n;
  for (const ch of s) { const v = AL.indexOf(ch); if (v < 0) throw new Error(`حرف Base62 غير صالح: ${ch}`); x = x * 62n + BigInt(v); }
  let h = x.toString(16); if (h.length % 2) h = '0' + h;
  return Buffer.from(h === '0' ? '' : h, 'hex');
}

function ascii85Decode(input) {
  let s = String(input).replace(/^<~/, '').replace(/~>$/, '').replace(/\s+/g, '');
  const out = []; let tuple = [];
  for (const ch of s) {
    if (ch === 'z' && tuple.length === 0) { out.push(0, 0, 0, 0); continue; }
    const v = ch.charCodeAt(0) - 33;
    if (v < 0 || v > 84) throw new Error('حرف ASCII85 غير صالح');
    tuple.push(v);
    if (tuple.length === 5) {
      let n = 0; for (const t of tuple) n = n * 85 + t;
      out.push((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
      tuple = [];
    }
  }
  if (tuple.length) {
    const pad = 5 - tuple.length;
    for (let i = 0; i < pad; i++) tuple.push(84);
    let n = 0; for (const t of tuple) n = n * 85 + t;
    const bytes = [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
    for (let i = 0; i < 4 - pad; i++) out.push(bytes[i]);
  }
  return Buffer.from(out);
}

// Decode `data` under `scheme`. `key` is used by xor/rotN. Returns a string.
export function decode(scheme, data, key = '') {
  const text = String(data ?? '');
  switch (String(scheme || '').toLowerCase()) {
    case 'base64': case 'b64': return Buffer.from(text.replace(/\s+/g, ''), 'base64').toString('utf8');
    case 'base64url': return Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, ''), 'base64').toString('utf8');
    case 'base32': return base32Decode(text).toString('utf8');
    case 'base58': return base58Decode(text).toString('utf8');
    case 'base62': return base62Decode(text).toString('utf8');
    case 'qp': case 'quoted-printable': return text.replace(/=\r?\n/g, '').replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    case 'html': case 'htmlentities': return text
      .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
      .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#?apos;|&apos;/g, "'");
    case 'hex': {
      const h = text.replace(/0x/gi, '').replace(/[\s:,]+/g, '');
      if (!/^[0-9a-f]*$/i.test(h) || h.length % 2) throw new Error('سلسلة hex غير صالحة');
      return Buffer.from(h, 'hex').toString('utf8');
    }
    case 'url': case 'urldecode': return decodeURIComponent(text.replace(/\+/g, ' '));
    case 'rot13': return rotN(text, 13);
    case 'rotn': case 'rot': { const n = ((parseInt(key, 10) || 0) % 26 + 26) % 26; return rotN(text, n); }
    case 'rot47': return text.replace(/[!-~]/g, c => String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
    case 'atbash': return text.replace(/[a-z]/g, c => String.fromCharCode(219 - c.charCodeAt(0)))
                              .replace(/[A-Z]/g, c => String.fromCharCode(155 - c.charCodeAt(0)));
    case 'binary': {
      const bits = text.replace(/[^01]/g, '');
      let out = ''; for (let i = 0; i + 8 <= bits.length; i += 8) out += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
      return out;
    }
    case 'decimal': case 'dec': return text.trim().split(/[\s,]+/).filter(Boolean).map(n => String.fromCharCode(parseInt(n, 10) & 0x10ffff)).join('');
    case 'morse': return text.trim().split(/\s*\/\s*|\s{2,}/).map(word =>
        word.trim().split(/\s+/).map(code => MORSE[code] || '').join('')).join(' ').trim();
    case 'reverse': return [...text].reverse().join('');
    case 'xor': {
      if (!key) throw new Error('XOR يحتاج مفتاحاً (key)');
      const keyBytes = /^[0-9a-f]+$/i.test(key) && key.length % 2 === 0 && key.length > 2
        ? Buffer.from(key, 'hex') : Buffer.from(key, 'utf8');
      const src = Buffer.from(text, 'latin1');
      const out = Buffer.alloc(src.length);
      for (let i = 0; i < src.length; i++) out[i] = src[i] ^ keyBytes[i % keyBytes.length];
      return out.toString('utf8');
    }
    case 'gzip': return zlib.gunzipSync(Buffer.from(text, 'base64')).toString('utf8');
    case 'zlib': case 'inflate': return zlib.inflateSync(Buffer.from(text, 'base64')).toString('utf8');
    case 'ascii85': case 'base85': return ascii85Decode(text).toString('utf8');
    case 'utf16': return Buffer.from(text.replace(/\s+/g, ''), 'hex').toString('utf16le');
    default: throw new Error(`مخطط فك غير مدعوم: ${String(scheme).slice(0, 30)}. المتاح: ${SCHEME_LIST.join(', ')}, xor`);
  }
}

/* ------------------------------------------------------------------ */
/* RSA solver (crypto category) — deterministic, bounded.              */
/* Honest limits: only works when n factors within our effort budget   */
/* (typical CTF moduli: small, or primes close enough for Fermat).     */
/* ------------------------------------------------------------------ */

function toBigInt(value) {
  const s = String(value ?? '').trim().replace(/[\s,_]/g, '');
  if (/^0x[0-9a-f]+$/i.test(s)) return BigInt(s);
  if (/^\d+$/.test(s)) return BigInt(s);
  throw new Error(`قيمة عددية غير صالحة: ${s.slice(0, 40)}`);
}
function modpow(base, exp, mod) {
  base = ((base % mod) + mod) % mod; let r = 1n;
  while (exp > 0n) { if (exp & 1n) r = (r * base) % mod; base = (base * base) % mod; exp >>= 1n; }
  return r;
}
function gcdBig(a, b) { a = a < 0n ? -a : a; b = b < 0n ? -b : b; while (b) { [a, b] = [b, a % b]; } return a; }
function absBig(x) { return x < 0n ? -x : x; }
function isqrt(n) {
  if (n < 0n) throw new Error('جذر لعدد سالب');
  if (n < 2n) return n;
  let x = n, y = (x + 1n) >> 1n;
  while (y < x) { x = y; y = (x + n / x) >> 1n; }
  return x;
}
function modinv(a, m) {
  let [oldR, r] = [((a % m) + m) % m, m];
  let [oldS, s] = [1n, 0n];
  while (r) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldS, s] = [s, oldS - q * s]; }
  if (oldR !== 1n) throw new Error('لا يوجد معكوس ضربي (e و φ غير أوّليين نسبياً).');
  return ((oldS % m) + m) % m;
}
const SMALL_PRIMES = [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n,41n,43n,47n];
function isProbablePrime(n) {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) { if (n % p === 0n) return n === p; }
  let d = n - 1n, r = 0n;
  while ((d & 1n) === 0n) { d >>= 1n; r++; }
  for (const a of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]) {
    let x = modpow(a % n, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let i = 0n; i < r - 1n; i++) { x = (x * x) % n; if (x === n - 1n) { composite = false; break; } }
    if (composite) return false;
  }
  return true;
}
function fermatFactor(n, maxIter = 400_000) {
  if ((n & 1n) === 0n) return 2n;
  let a = isqrt(n); if (a * a < n) a++;
  for (let i = 0; i < maxIter; i++, a++) {
    const b2 = a * a - n;
    const b = isqrt(b2);
    if (b * b === b2) { const f = a - b; if (f > 1n && f < n) return f; if (f === 1n) continue; }
  }
  return null;
}
// Sieve of primes ≤ B (used by ECM / Pollard p-1 stage bounds).
function primesUpTo(B) {
  const sieve = new Uint8Array(B + 1); const out = [];
  for (let i = 2; i <= B; i++) { if (!sieve[i]) { out.push(i); for (let j = i * i; j <= B; j += i) sieve[j] = 1; } }
  return out;
}
// Extended gcd that returns [gcd, inverse-if-coprime] — ECM uses the gcd as a factor.
function invOrGcd(a, n) {
  a = ((a % n) + n) % n; let [or, r] = [a, n], [os, s] = [1n, 0n];
  while (r) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; }
  return or === 1n ? [1n, ((os % n) + n) % n] : [or, 0n];
}
// Lenstra ECM: elliptic-curve factorization. Finds a factor when point arithmetic
// mod n hits a non-invertible denominator (its gcd with n is a proper factor).
function ecmAddOrThrow(P, Q, a, n) {
  if (P === null) return Q;
  if (Q === null) return P;
  const [x1, y1] = P, [x2, y2] = Q;
  if (x1 === x2 && (y1 + y2) % n === 0n) return null;
  let num, den;
  if (x1 === x2 && y1 === y2) { num = (3n * x1 * x1 + a) % n; den = (2n * y1) % n; }
  else { num = (((y2 - y1) % n) + n) % n; den = (((x2 - x1) % n) + n) % n; }
  const [g, inv] = invOrGcd(den, n);
  if (g !== 1n) throw { factor: g };
  const m = (num * inv) % n;
  const x3 = (((m * m - x1 - x2) % n) + n) % n;
  const y3 = (((m * (x1 - x3) - y1) % n) + n) % n;
  return [x3, y3];
}
function ecmMul(k, P, a, n) {
  let R = null, base = P;
  while (k > 0n) { if (k & 1n) R = ecmAddOrThrow(R, base, a, n); base = ecmAddOrThrow(base, base, a, n); if (base === null) break; k >>= 1n; }
  return R;
}
function ecmFactor(n, B1 = 50000, curves = 60, deadline = Infinity) {
  if (n % 2n === 0n) return 2n;
  if (n % 3n === 0n) return 3n;
  const primes = primesUpTo(B1);
  let st = ((n % 2147483629n) + 12345n); const rnd = () => { st = (st * 48271n) % 2147483647n; return st; };
  for (let i = 0; i < curves; i++) {
    if (Date.now() > deadline) return null;
    const a = rnd() % n;
    let P = [rnd() % n, rnd() % n];
    try {
      for (const q of primes) { let qk = BigInt(q); while (qk * BigInt(q) <= BigInt(B1)) qk *= BigInt(q); P = ecmMul(qk, P, a, n); if (P === null) break; }
    } catch (e) { const f = e.factor; if (f > 1n && f < n) return f; }
  }
  return null;
}
// Pollard p-1: factors n fast when some prime factor p has smooth (p-1).
function pollardPminus1(n, B = 100000) {
  let a = 2n;
  for (let j = 2n; j <= BigInt(B); j++) {
    a = modpow(a, j, n);
    if ((j & 0x3ffn) === 0n || j === BigInt(B)) {    // check gcd periodically
      const d = gcdBig(a - 1n, n);
      if (d > 1n && d < n) return d;
      if (d === n) return null;
    }
  }
  const d = gcdBig(a - 1n, n);
  return d > 1n && d < n ? d : null;
}
// Brent's variant of Pollard's rho with batched gcd — fast and robust; cracks
// typical CTF semiprimes in well under a millisecond.
function pollardRho(n, deadline) {
  if ((n & 1n) === 0n) return 2n;
  for (let c = 1n; c < 64n; c++) {
    const f = v => ((v * v) % n + c) % n;
    let y = 2n, r = 1n, q = 1n, g = 1n, x = 2n, ys = 2n;
    while (g === 1n) {
      x = y;
      for (let i = 0n; i < r; i++) y = f(y);
      let k = 0n;
      while (k < r && g === 1n) {
        ys = y;
        const lim = (r - k) < 256n ? (r - k) : 256n;
        for (let i = 0n; i < lim; i++) { y = f(y); q = (q * absBig(x - y)) % n; }
        g = gcdBig(q, n); k += 256n;
      }
      r <<= 1n;
      if (Date.now() > deadline) return null;
    }
    if (g === n) { do { ys = f(ys); g = gcdBig(absBig(x - ys), n); } while (g === 1n); }
    if (g !== 1n && g !== n) return g;
  }
  return null;
}
function factorize(n, budgetMs = 12_000) {
  const deadline = Date.now() + budgetMs;
  const factors = [];
  const stack = [n];
  while (stack.length) {
    if (Date.now() > deadline) throw new Error('تعذّر تحليل n ضمن المهلة — المعامل أكبر من قدرة هذا الوكيل على التحليل بصدق.');
    const m = stack.pop();
    if (m === 1n) continue;
    if (isProbablePrime(m)) { factors.push(m); continue; }
    let d = null;
    for (const p of SMALL_PRIMES) { if (m % p === 0n) { d = p; break; } }
    // Pollard's rho first — general-purpose and near-instant on small/medium moduli,
    // so typical CTF RSA factors in well under a millisecond (no wasted warm-up).
    if (!d) d = pollardRho(m, Math.min(deadline, Date.now() + 1500));
    // A quick Fermat pass catches close primes instantly.
    if (!d) d = fermatFactor(m, 20_000);
    // Pollard p-1 catches smooth (p-1) factors.
    if (!d) d = pollardPminus1(m, 100_000);
    // ECM catches medium factors that rho is slow on (deadline-bounded).
    if (!d && Date.now() < deadline) d = ecmFactor(m, 20000, 40, deadline);
    // Last-resort long rho/fermat within the remaining budget.
    if (!d) d = pollardRho(m, deadline);
    // Last resort: a longer Fermat sweep before admitting defeat.
    if (!d) d = fermatFactor(m, 400_000);
    if (!d) throw new Error('فشل تحليل n إلى عوامله الأولية (المعامل قوي جداً لهذا الوكيل).');
    stack.push(d, m / d);
  }
  return factors.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
function bigintToBytes(m) {
  if (m === 0n) return Buffer.from([0]);
  let hex = m.toString(16); if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}
// Integer k-th root (floor) of a BigInt.
function irootBig(n, k) {
  if (n < 0n) throw new Error('جذر لعدد سالب');
  if (n < 2n) return n;
  const kk = BigInt(k);
  let hi = 1n; while (hi ** kk <= n) hi <<= 1n;
  let lo = hi >> 1n;
  while (lo < hi) { const mid = (lo + hi + 1n) >> 1n; if (mid ** kk <= n) lo = mid; else hi = mid - 1n; }
  return lo;
}
function parseBigList(v) {
  if (Array.isArray(v)) return v.map(toBigInt);
  return String(v ?? '').match(/0x[0-9a-f]+|\d+/gi)?.map(toBigInt) || [];
}
function rsaResult(info, M) {
  const bytes = bigintToBytes(M);
  return { report: `${info.join('\n')}\nm (عدد) = ${M}\nm (نص) = ${bytes.toString('utf8')}`,
    evidence: `${bytes.toString('utf8')}\n${bytes.toString('latin1')}\n${M}\n${bytes.toString('hex')}` };
}
// Common-modulus attack: same n, two coprime exponents, two ciphertexts.
function rsaCommonModulus(a) {
  const n = toBigInt(a.n), e1 = toBigInt(a.e ?? a.e1), e2 = toBigInt(a.e2), c1 = toBigInt(a.c ?? a.c1), c2 = toBigInt(a.c2);
  // Extended gcd of e1,e2.
  let [oldR, r] = [e1, e2], [oldS, s] = [1n, 0n], [oldT, t] = [0n, 1n];
  while (r) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldS, s] = [s, oldS - q * s]; [oldT, t] = [t, oldT - q * t]; }
  if (oldR !== 1n) throw new Error('الأُسّان ليسا أوّليين نسبياً — هجوم المعامل المشترك لا ينطبق.');
  const inv = x => modinv(((x % n) + n) % n, n);
  const m = (modpow(oldS < 0n ? inv(c1) : c1, oldS < 0n ? -oldS : oldS, n) *
             modpow(oldT < 0n ? inv(c2) : c2, oldT < 0n ? -oldT : oldT, n)) % n;
  return rsaResult(['هجوم المعامل المشترك (common modulus) نجح.', `n = ${n}`], m);
}
// Common-factor: two moduli share a prime → gcd factors both.
function rsaCommonFactor(a) {
  const n = toBigInt(a.n), n2 = toBigInt(a.n2), e = toBigInt(a.e ?? 65537n), c = toBigInt(a.c);
  const p = gcdBig(n, n2);
  if (p === 1n || p === n) throw new Error('لا يوجد عامل مشترك بين المعاملين.');
  const q = n / p, phi = (p - 1n) * (q - 1n), d = modinv(e, phi);
  return rsaResult(['عامل مشترك بين معاملين (shared prime) نجح.', `p = ${p}`, `q = ${q}`, `d = ${d}`], modpow(c, d, n));
}
// Håstad broadcast / small-e: eth root over CRT-combined ciphertexts (or single).
function rsaBroadcast(a) {
  const e = Number(toBigInt(a.e ?? 3n));
  const ns = parseBigList(a.n), cs = parseBigList(a.c);
  if (ns.length === 1) { // plain cube-root (no modular reduction occurred)
    const r = irootBig(cs[0], e);
    if (r ** BigInt(e) === cs[0]) return rsaResult([`جذر نسبته e=${e} (الرسالة أصغر من n) نجح.`], r);
    throw new Error('الجذر غير تام — لم تكن الرسالة صغيرة بما يكفي.');
  }
  if (ns.length < e) throw new Error(`Håstad يحتاج ${e} رسائل على الأقل (e=${e})، وُجد ${ns.length}.`);
  // CRT combine the first e congruences.
  let N = 1n; for (let i = 0; i < e; i++) N *= ns[i];
  let x = 0n;
  for (let i = 0; i < e; i++) { const Ni = N / ns[i]; x = (x + cs[i] * Ni * modinv(Ni % ns[i], ns[i])) % N; }
  const r = irootBig(x, e);
  if (r ** BigInt(e) === x) return rsaResult([`هجوم Håstad broadcast (e=${e}) نجح.`], r);
  throw new Error('جذر Håstad غير تام — تحقّق من المدخلات.');
}
// Wiener's attack: when d is small (e is large, close to n), the continued-fraction
// convergents of e/n reveal k/d. Returns the private exponent d, or null.
function wienerAttack(e, n) {
  // Continued-fraction quotients of e/n.
  const cf = []; let [a, b] = [e, n];
  while (b) { cf.push(a / b); [a, b] = [b, a % b]; }
  // Walk the convergents h/k.
  let h0 = 0n, h1 = 1n, k0 = 1n, k1 = 0n;
  for (const q of cf) {
    const h = q * h1 + h0, k = q * k1 + k0;
    h0 = h1; h1 = h; k0 = k1; k1 = k;
    const kNum = h, dCand = k;          // convergent = k/d in Wiener's notation
    if (kNum === 0n || dCand === 0n) continue;
    if ((e * dCand - 1n) % kNum !== 0n) continue;
    const phi = (e * dCand - 1n) / kNum;
    const s = n - phi + 1n;             // p + q
    const disc = s * s - 4n * n;        // (p - q)^2
    if (disc < 0n) continue;
    const r = isqrt(disc);
    if (r * r === disc) return dCand;   // exact square → genuine d
  }
  return null;
}
// Solve textbook RSA. Give {n,e,c} to recover the plaintext integer and its bytes,
// or pass d directly to skip factoring. Returns a report + evidence (the decoded text).
export function rsaSolve(args = {}) {
  const { n, e, c, d } = args;
  // Route to a specialised attack when the inputs signal one.
  if (args.c2 != null && args.e2 != null) return rsaCommonModulus(args);          // common modulus
  if (args.n2 != null) return rsaCommonFactor(args);                              // shared prime
  if (Array.isArray(n) || Array.isArray(c) || /[,\s].*\d.*[,\s]/.test(String(n))) // broadcast (multiple n/c)
    { const ns = parseBigList(n); if (ns.length > 1) return rsaBroadcast(args); }
  const N = toBigInt(n);
  const E = (e != null && String(e).trim()) ? toBigInt(e) : 65537n;
  const C = toBigInt(c);
  const info = [`n = ${N}`, `e = ${E}`, `c = ${C}`];
  let D;
  if (d != null && String(d).trim()) {
    D = toBigInt(d);
    info.push('استُخدم d المعطى مباشرةً.');
  } else if (E <= 11n && irootBig(C, Number(E)) ** E === C) {
    // Small e with un-reduced message: plaintext is the exact eth root of c.
    info.push(`✔ هجوم الجذر (e=${E}، الرسالة أصغر من n) نجح.`);
    return rsaResult(info, irootBig(C, Number(E)));
  } else {
    // Wiener first: cheap, and the only hope when n is 1024-bit+ but d is small
    // (e large/close to n). Try it before attempting to factor a big modulus.
    const wiener = wienerAttack(E, N);
    if (wiener) {
      D = wiener;
      info.push('✔ هجوم Wiener نجح (d صغير / e كبير قريب من n).');
      info.push(`d = ${D}`);
    } else {
      const factors = factorize(N);
      info.push(`عوامل n (${factors.length}): ${factors.join(' × ')}`);
      let phi = 1n;
      for (const p of [...new Set(factors.map(String))].map(BigInt)) {
        const count = factors.filter(f => f === p).length;
        phi *= (p - 1n) * (p ** BigInt(count - 1));
      }
      info.push(`φ(n) = ${phi}`);
      D = modinv(E, phi);
      info.push(`d = ${D}`);
    }
  }
  const M = modpow(C, D, N);
  const bytes = bigintToBytes(M);
  const text = bytes.toString('utf8');
  const latin = bytes.toString('latin1');
  return {
    report: `${info.join('\n')}\nm (عدد) = ${M}\nm (نص) = ${text}`,
    evidence: `${text}\n${latin}\n${M}\n${bytes.toString('hex')}`,
  };
}

/* ------------------------------------------------------------------ */
/* Mersenne Twister (MT19937) state recovery (crypto category).        */
/* 624 consecutive 32-bit outputs fully reveal the internal state, so  */
/* every past/future output becomes predictable. Classic "insecure RNG"*/
/* CTF. If a ciphertext is given, we XOR it with the recovered          */
/* keystream (next outputs as bytes) to reveal the plaintext/flag.     */
/* ------------------------------------------------------------------ */

const MT_U32 = x => x >>> 0;
function mtUntemper(y) {
  y = MT_U32(y);
  y ^= y >>> 18;
  y ^= (y << 15) & 0xefc60000; y = MT_U32(y);
  let t = y; for (let i = 0; i < 5; i++) t = MT_U32(y ^ ((t << 7) & 0x9d2c5680)); y = t;
  let s = y; for (let i = 0; i < 3; i++) s = MT_U32(y ^ (s >>> 11)); y = s;
  return MT_U32(y);
}
function mtTemper(y) {
  y = MT_U32(y);
  y ^= y >>> 11;
  y ^= (y << 7) & 0x9d2c5680;
  y ^= (y << 15) & 0xefc60000;
  y ^= y >>> 18;
  return MT_U32(y);
}
// Build a generator positioned right after `outputs` (recovered from the last 624).
function mtCloneAfter(outputs) {
  const block = outputs.slice(-624);
  const mt = block.map(mtUntemper);
  let idx = 624;
  return function next() {
    if (idx >= 624) {
      for (let k = 0; k < 624; k++) {
        const y = MT_U32((mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7fffffff));
        mt[k] = MT_U32(mt[(k + 397) % 624] ^ (y >>> 1));
        if (y & 1) mt[k] = MT_U32(mt[k] ^ 0x9908b0df);
      }
      idx = 0;
    }
    return mtTemper(mt[idx++]);
  };
}
function parseUint32List(input) {
  if (Array.isArray(input)) return input.map(v => MT_U32(Number(v)));
  return String(input ?? '').match(/\d+/g)?.map(n => MT_U32(Number(n))) || [];
}
// Recover MT19937 and predict. args: { outputs, count=16, ciphertextHex }
export function mt19937Solve({ outputs, count = 16, ciphertextHex } = {}) {
  const list = parseUint32List(outputs);
  if (list.length < 624) throw new Error(`يلزم 624 مخرَجاً متتالياً على الأقل لاستعادة حالة MT19937 (وجدت ${list.length}).`);
  // Integrity: regenerating the recovered block must reproduce the given outputs.
  const roundtrip = list.slice(-624).map(mtUntemper).map(mtTemper);
  const ok = roundtrip.every((v, i) => v === MT_U32(list.slice(-624)[i]));
  const nextGen = mtCloneAfter(list);
  const n = Math.min(Math.max(parseInt(count, 10) || 16, 1), 2048);
  const predicted = []; for (let i = 0; i < n; i++) predicted.push(nextGen());
  const info = [
    `عدد المخرجات المُعطاة: ${list.length} — ${ok ? '✔ استُعيدت الحالة بنجاح (MT19937)' : '⚠ فشل التحقق من الحالة'}`,
    `القيمة التالية المتوقعة: ${predicted[0]} (0x${predicted[0].toString(16)})`,
    `المخرجات التالية (${n}): ${predicted.slice(0, 16).join(', ')}${n > 16 ? ' …' : ''}`,
  ];
  // Byte views of the predicted keystream (both endiannesses) — a flag often lives here.
  const le = Buffer.alloc(predicted.length * 4), be = Buffer.alloc(predicted.length * 4);
  predicted.forEach((v, i) => { le.writeUInt32LE(v >>> 0, i * 4); be.writeUInt32BE(v >>> 0, i * 4); });
  const lowBytes = Buffer.from(predicted.map(v => v & 0xff));
  let xorText = '';
  if (ciphertextHex && /^[0-9a-f\s]+$/i.test(String(ciphertextHex))) {
    const ct = Buffer.from(String(ciphertextHex).replace(/\s+/g, ''), 'hex');
    // Keystream = predicted outputs as little-endian bytes (most common convention).
    const out = Buffer.alloc(ct.length);
    for (let i = 0; i < ct.length; i++) out[i] = ct[i] ^ le[i % le.length];
    xorText = out.toString('latin1');
    info.push(`فك XOR للنص المشفّر بمفتاح المولّد: ${xorText.slice(0, 200)}`);
  }
  return {
    report: info.join('\n'),
    evidence: [predicted.join(','), le.toString('latin1'), be.toString('latin1'),
      lowBytes.toString('latin1'), xorText].join('\n'),
  };
}

/* ------------------------------------------------------------------ */
/* Auto multi-layer decoder (encoding category).                       */
/* Brute-forces chains of decoders until the flag appears — crushes    */
/* "peel the layers" challenges without needing the model to guess.    */
/* ------------------------------------------------------------------ */

const AUTO_SCHEMES = ['base64', 'base64url', 'base32', 'base58', 'base62', 'hex', 'url', 'rot13', 'rot47',
  'atbash', 'binary', 'decimal', 'morse', 'reverse', 'ascii85', 'gzip', 'zlib', 'qp', 'html'];
const isPrintable = s => typeof s === 'string' && s.length > 0 && /^[\x09\x0a\x0d\x20-\x7e]*$/.test(s);

export function autoDecode({ data, flagFormat, maxDepth = 5 } = {}) {
  const re = buildFlagRegex(flagFormat);
  const start = String(data ?? '').trim();
  const direct = findFlag(start, re);
  if (direct) return { report: `الفلاج موجود في المدخل مباشرة: ${direct}`, evidence: start };
  const depth = Math.min(Math.max(parseInt(maxDepth, 10) || 5, 1), 6);
  const seen = new Set();
  const samples = [];
  let frontier = [{ text: start, path: [] }];
  for (let d = 0; d < depth; d++) {
    const nextFrontier = [];
    for (const node of frontier) {
      for (const scheme of AUTO_SCHEMES) {
        let out;
        try { out = decode(scheme, node.text); } catch { continue; }
        if (!out || out === node.text) continue;
        const sig = out.slice(0, 200);
        if (seen.has(sig)) continue;
        seen.add(sig);
        const path = [...node.path, scheme];
        const hit = findFlag(out, re);
        if (hit) return { report: `✔ سلسلة الفك: ${path.join(' → ')}\nالناتج: ${out.slice(0, 400)}`, evidence: `${hit}\n${out}` };
        if (samples.length < 60) samples.push(`${path.join('→')}: ${out.slice(0, 80)}`);
        if (isPrintable(out) && out.length <= 8000) nextFrontier.push({ text: out, path });
      }
    }
    frontier = nextFrontier.slice(0, 800);
    if (!frontier.length) break;
  }
  return {
    report: `لم أجد الفلاج ضمن عمق ${depth}. جرّبت ${seen.size} ناتجاً. عيّنات:\n${samples.slice(0, 30).join('\n')}`,
    evidence: samples.join('\n'),
  };
}

/* ------------------------------------------------------------------ */
/* XOR toolkit (crypto category).                                      */
/* ------------------------------------------------------------------ */

function toBuf(data, dataHex) {
  if (dataHex) return Buffer.from(String(dataHex).replace(/\s+/g, ''), 'hex');
  return Buffer.from(String(data ?? ''), 'latin1');
}
function printableScore(buf) {
  let s = 0;
  for (const b of buf) {
    if (b === 0x20 || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)) s += 2;
    else if (b >= 0x20 && b <= 0x7e) s += 1;
    else if (b === 0x09 || b === 0x0a || b === 0x0d) s += 0;
    else s -= 5;
  }
  return s;
}
// Fraction of bytes that are ordinary printable text. A GENUINE XOR break yields
// readable plaintext (ratio ≈ 1); a wrong key leaves mostly garbage (low ratio).
// We use this to REJECT coincidental flag matches in garbage — the sacred rule:
// a wrong answer is forbidden even at the cost of a solve. A single "CTF{hO}"
// sitting in non-printable noise must never be reported as a flag.
function textRatio(buf) {
  if (!buf.length) return 0;
  let good = 0;
  for (const b of buf) if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) good++;
  return good / buf.length;
}
// A flag recovered from an UNVERIFIABLE transform (XOR with an unknown key) is only
// trustworthy when BOTH hold:
//   1. the whole decryption is clean readable text (a wrong key leaves garbage), and
//   2. the matched flag spans most of that decryption — i.e. it isn't a short
//      coincidental "CTF{..}" fragment floating inside otherwise-unrelated bytes.
// Printability-maximising column solvers can land on a WRONG-but-printable key, so
// ratio alone is not enough; the span check kills the "CTF{fUn9}" style false hit.
// Sacred rule: refuse to report rather than risk a wrong flag.
const XOR_TEXT_MIN = 0.97;
const XOR_SPAN_MIN = 0.6;
function xorTrust(decoded, flag) {
  const buf = Buffer.isBuffer(decoded) ? decoded : Buffer.from(String(decoded), 'latin1');
  if (textRatio(buf) < XOR_TEXT_MIN) return false;
  if (flag && buf.length && String(flag).length < buf.length * XOR_SPAN_MIN) return false;
  return true;
}
// Single-byte XOR brute: finds the key that reveals the flag (or best printable).
export function xorBrute({ data, dataHex, flagFormat } = {}) {
  const re = buildFlagRegex(flagFormat);
  const buf = toBuf(data, dataHex);
  const hits = []; let best = { score: -1e9, key: 0, text: '' };
  for (let k = 0; k < 256; k++) {
    const out = Buffer.alloc(buf.length);
    for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ k;
    const s = out.toString('latin1');
    const hit = findFlag(s, re);
    if (hit && xorTrust(out, hit)) hits.push({ key: k, flag: hit, text: s });
    const sc = printableScore(out);
    if (sc > best.score) best = { score: sc, key: k, text: s };
  }
  if (hits.length)
    return { report: `✔ XOR أحادي البايت: ${hits.map(h => `key=0x${h.key.toString(16).padStart(2,'0')} → ${h.flag}`).join('؛ ')}`,
      evidence: hits.map(h => `${h.flag}\n${h.text}`).join('\n') };
  return { report: `لم يُطابق أي مفتاح الصيغة. أفضل مفتاح (أكثر قابلية للقراءة) key=0x${best.key.toString(16).padStart(2,'0')}:\n${best.text.slice(0, 200)}`,
    evidence: best.text };
}
// Known-plaintext: key = ciphertext XOR known plaintext (repeating).
export function xorKnownPlain({ dataHex, data, known, flagFormat } = {}) {
  const buf = toBuf(data, dataHex);
  const kb = Buffer.from(String(known ?? ''), 'latin1');
  if (!kb.length) throw new Error('أعطِ نصاً معلوماً (known) لاشتقاق المفتاح.');
  const key = Buffer.alloc(kb.length);
  for (let i = 0; i < kb.length; i++) key[i] = buf[i] ^ kb[i];
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % key.length];
  const re = buildFlagRegex(flagFormat);
  const s = out.toString('latin1');
  const hit = findFlag(s, re);
  return { report: `المفتاح المُشتق: ${key.toString('latin1')} (hex ${key.toString('hex')})\nفك كامل: ${s.slice(0,200)}${hit ? `\n🏁 ${hit}` : ''}`, evidence: `${hit || ''}\n${s}\n${key.toString('latin1')}` };
}
// Repeating-key XOR: recover key length via normalized Hamming distance, then
// solve each column as single-byte by printability. Also crib-drags the flag prefix.
function hamming(a, b) { let d = 0; for (let i = 0; i < a.length; i++) { let x = a[i] ^ b[i]; while (x) { d += x & 1; x >>= 1; } } return d; }
export function xorRepeating({ data, dataHex, flagFormat, keySize } = {}) {
  const re = buildFlagRegex(flagFormat);
  const buf = toBuf(data, dataHex);
  if (buf.length < 4) throw new Error('بيانات قصيرة جداً.');
  // Crib-drag: slide the flag-format prefix (e.g. "CTF{") to recover a key fragment.
  const cribMatch = String(flagFormat || '').match(/^([A-Za-z0-9_]+)\\?\{/);
  const crib = cribMatch ? cribMatch[1] + '{' : 'flag{';
  // Candidate key sizes.
  const sizes = keySize ? [parseInt(keySize, 10)] : [];
  if (!sizes.length) {
    const scored = [];
    for (let ks = 1; ks <= Math.min(40, buf.length >> 1); ks++) {
      let total = 0, n = 0;
      for (let i = 0; i + 2 * ks <= buf.length && n < 4; i += ks) { total += hamming(buf.subarray(i, i + ks), buf.subarray(i + ks, i + 2 * ks)) / ks; n++; }
      if (n) scored.push([ks, total / n]);
    }
    scored.sort((a, b) => a[1] - b[1]);
    sizes.push(...scored.slice(0, 5).map(s => s[0]));
  }
  for (const ks of sizes) {
    if (!ks || ks < 1) continue;
    const key = Buffer.alloc(ks);
    for (let col = 0; col < ks; col++) {
      let best = { score: -1e9, k: 0 };
      const column = [];
      for (let i = col; i < buf.length; i += ks) column.push(buf[i]);
      const colBuf = Buffer.from(column);
      for (let k = 0; k < 256; k++) {
        const out = Buffer.alloc(colBuf.length);
        for (let i = 0; i < colBuf.length; i++) out[i] = colBuf[i] ^ k;
        const sc = printableScore(out);
        if (sc > best.score) best = { score: sc, k };
      }
      key[col] = best.k;
    }
    const out = Buffer.alloc(buf.length);
    for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % ks];
    const s = out.toString('latin1');
    const hit = findFlag(s, re);
    if (hit && xorTrust(out, hit)) return { report: `✔ مفتاح متكرّر طوله ${ks}: "${key.toString('latin1')}"\n${s.slice(0, 300)}`, evidence: `${hit}\n${s}` };
  }
  // Crib-drag (SAFE): slide the known flag prefix; only trust a key length the crib
  // can VALIDATE — i.e. where the crib spans the period so repeated key positions
  // must agree. We never "force" the prefix on a longer key (that would fabricate a
  // flag), so a reported result is always a genuine decryption, never a guess.
  const cribBytes = [...crib].map(c => c.charCodeAt(0));
  for (let off = 0; off + cribBytes.length <= buf.length; off++) {
    const frag = cribBytes.map((cb, i) => buf[off + i] ^ cb);
    if (!frag.every(b => b >= 0x20 && b <= 0x7e)) continue;
    for (let p = 1; p < cribBytes.length; p++) {          // p < cribLen ⇒ crib validates it
      let consistent = true;
      for (let i = p; i < frag.length; i++) if (frag[i] !== frag[i - p]) { consistent = false; break; }
      if (!consistent) continue;
      const key = frag.slice(0, p);
      const out = Buffer.alloc(buf.length);
      for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[(((i - off) % p) + p) % p];
      const s = out.toString('latin1');
      const hit = findFlag(s, re);
      if (hit && xorTrust(out, hit)) return { report: `✔ crib-drag بطول ${p}: "${Buffer.from(key).toString('latin1')}"\n${s.slice(0, 300)}`, evidence: `${hit}\n${s}` };
    }
  }
  return { report: 'تعذّر كسر XOR المتكرّر آلياً. جرّب تحديد keySize يدوياً أو known-plaintext.', evidence: '' };
}

/* ------------------------------------------------------------------ */
/* Classical ciphers (crypto category): Vigenère, Affine.              */
/* ------------------------------------------------------------------ */

export function vigenere({ data, key, flagFormat, mode = 'decrypt' } = {}) {
  const text = String(data ?? '');
  const re = buildFlagRegex(flagFormat);
  if (key) {
    const k = String(key).toLowerCase().replace(/[^a-z]/g, '');
    if (!k) throw new Error('مفتاح Vigenère فارغ.');
    let ki = 0;
    const sign = mode === 'encrypt' ? 1 : -1;
    const out = text.replace(/[A-Za-z]/g, ch => {
      const base = ch <= 'Z' ? 65 : 97;
      const shift = (k.charCodeAt(ki % k.length) - 97) * sign;
      ki++;
      return String.fromCharCode((ch.charCodeAt(0) - base + shift + 26) % 26 + base);
    });
    const hit = findFlag(out, re);
    return { report: `Vigenère (${mode}, key=${k}):\n${out.slice(0, 300)}${hit ? `\n🏁 ${hit}` : ''}`, evidence: `${hit || ''}\n${out}` };
  }
  // No key: break via Index of Coincidence to guess length, then chi-squared per column.
  const letters = text.toUpperCase().replace(/[^A-Z]/g, '');
  if (letters.length < 20) throw new Error('نص قصير جداً لكسر Vigenère بلا مفتاح.');
  const ENG = [8.2,1.5,2.8,4.3,12.7,2.2,2.0,6.1,7.0,0.15,0.77,4.0,2.4,6.7,7.5,1.9,0.095,6.0,6.3,9.1,2.8,0.98,2.4,0.15,2.0,0.074];
  const icFor = len => {
    let sum = 0;
    for (let s = 0; s < len; s++) {
      const col = []; for (let i = s; i < letters.length; i += len) col.push(letters.charCodeAt(i) - 65);
      const f = new Array(26).fill(0); col.forEach(c => f[c]++);
      let ic = 0; const n = col.length; if (n < 2) continue;
      for (let c = 0; c < 26; c++) ic += f[c] * (f[c] - 1); ic /= n * (n - 1);
      sum += ic;
    }
    return sum / len;
  };
  let bestLen = 1, bestDelta = 1e9;
  for (let len = 1; len <= Math.min(20, letters.length >> 1); len++) {
    const delta = Math.abs(icFor(len) - 0.0667);
    if (delta < bestDelta) { bestDelta = delta; bestLen = len; }
  }
  const keyChars = [];
  for (let s = 0; s < bestLen; s++) {
    const col = []; for (let i = s; i < letters.length; i += bestLen) col.push(letters.charCodeAt(i) - 65);
    let best = { chi: 1e18, shift: 0 };
    for (let sh = 0; sh < 26; sh++) {
      const f = new Array(26).fill(0); col.forEach(c => f[(c - sh + 26) % 26]++);
      let chi = 0; for (let c = 0; c < 26; c++) { const e = ENG[c] / 100 * col.length; chi += (f[c] - e) ** 2 / (e || 1); }
      if (chi < best.chi) best = { chi, shift: sh };
    }
    keyChars.push(String.fromCharCode(65 + best.shift));
  }
  const guessed = keyChars.join('').toLowerCase();
  return vigenere({ data: text, key: guessed, flagFormat, mode: 'decrypt' });
}
export function affine({ data, flagFormat } = {}) {
  const text = String(data ?? '');
  const re = buildFlagRegex(flagFormat);
  const coprime = [1,3,5,7,9,11,15,17,19,21,23,25];
  const inv = a => { for (let x = 1; x < 26; x++) if ((a * x) % 26 === 1) return x; return 1; };
  const hits = []; let best = { score: -1e9, text: '', a: 1, b: 0 };
  for (const a of coprime) {
    const ai = inv(a);
    for (let b = 0; b < 26; b++) {
      const out = text.replace(/[A-Za-z]/g, ch => { const base = ch <= 'Z' ? 65 : 97; return String.fromCharCode((ai * ((ch.charCodeAt(0) - base) - b + 260)) % 26 + base); });
      const hit = findFlag(out, re);
      if (hit) hits.push({ a, b, flag: hit, text: out });
      const sc = printableScore(Buffer.from(out, 'latin1'));
      if (sc > best.score) best = { score: sc, text: out, a, b };
    }
  }
  if (hits.length) return { report: `✔ Affine: ${hits.map(h => `a=${h.a},b=${h.b} → ${h.flag}`).join('؛ ')}`, evidence: hits.map(h => `${h.flag}\n${h.text}`).join('\n') };
  return { report: `لا تطابق. أفضل تخمين a=${best.a},b=${best.b}:\n${best.text.slice(0, 200)}`, evidence: best.text };
}

/* ------------------------------------------------------------------ */
/* Hash length-extension (MD5 / SHA-1 / SHA-256).                      */
/* Reimplements each compression with a settable initial state so that,*/
/* given H(secret‖message) and len(secret‖message), we forge           */
/* H(secret‖message‖gluepad‖append) without knowing the secret.         */
/* ------------------------------------------------------------------ */
const _rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
const _rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const K256 = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256Block(H, b, off) {
  const w = new Uint32Array(64);
  for (let i = 0; i < 16; i++) w[i] = (b[off+i*4]<<24 | b[off+i*4+1]<<16 | b[off+i*4+2]<<8 | b[off+i*4+3]) >>> 0;
  for (let i = 16; i < 64; i++) { const s0 = _rotr(w[i-15],7)^_rotr(w[i-15],18)^(w[i-15]>>>3); const s1 = _rotr(w[i-2],17)^_rotr(w[i-2],19)^(w[i-2]>>>10); w[i] = (w[i-16]+s0+w[i-7]+s1)>>>0; }
  let [a,b2,c,d,e,f,g,h] = H;
  for (let i = 0; i < 64; i++) { const S1=_rotr(e,6)^_rotr(e,11)^_rotr(e,25); const ch=(e&f)^(~e&g); const t1=(h+S1+ch+K256[i]+w[i])>>>0; const S0=_rotr(a,2)^_rotr(a,13)^_rotr(a,22); const maj=(a&b2)^(a&c)^(b2&c); const t2=(S0+maj)>>>0; h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b2;b2=a;a=(t1+t2)>>>0; }
  H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b2)>>>0;H[2]=(H[2]+c)>>>0;H[3]=(H[3]+d)>>>0;H[4]=(H[4]+e)>>>0;H[5]=(H[5]+f)>>>0;H[6]=(H[6]+g)>>>0;H[7]=(H[7]+h)>>>0;
}
function sha1Block(H, b, off) {
  const w = new Uint32Array(80);
  for (let i = 0; i < 16; i++) w[i] = (b[off+i*4]<<24 | b[off+i*4+1]<<16 | b[off+i*4+2]<<8 | b[off+i*4+3]) >>> 0;
  for (let i = 16; i < 80; i++) w[i] = _rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);
  let [a,b2,c,d,e] = H;
  for (let i = 0; i < 80; i++) { let f, k; if (i<20){f=(b2&c)|(~b2&d);k=0x5a827999;} else if(i<40){f=b2^c^d;k=0x6ed9eba1;} else if(i<60){f=(b2&c)|(b2&d)|(c&d);k=0x8f1bbcdc;} else {f=b2^c^d;k=0xca62c1d6;} const t=(_rotl(a,5)+f+e+k+w[i])>>>0; e=d;d=c;c=_rotl(b2,30);b2=a;a=t; }
  H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b2)>>>0;H[2]=(H[2]+c)>>>0;H[3]=(H[3]+d)>>>0;H[4]=(H[4]+e)>>>0;
}
const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
const MD5_K = Array.from({length:64},(_,i)=>Math.floor(Math.abs(Math.sin(i+1))*4294967296)>>>0);
function md5Block(H, b, off) {
  const m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) m[i] = (b[off+i*4] | b[off+i*4+1]<<8 | b[off+i*4+2]<<16 | b[off+i*4+3]<<24) >>> 0;  // little-endian
  let [a,b2,c,d] = H;
  for (let i = 0; i < 64; i++) { let f, g; if(i<16){f=(b2&c)|(~b2&d);g=i;} else if(i<32){f=(d&b2)|(~d&c);g=(5*i+1)%16;} else if(i<48){f=b2^c^d;g=(3*i+5)%16;} else {f=c^(b2|~d);g=(7*i)%16;} f=(f+a+MD5_K[i]+m[g])>>>0; a=d;d=c;c=b2;b2=(b2+_rotl(f,MD5_S[i]))>>>0; }
  H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b2)>>>0;H[2]=(H[2]+c)>>>0;H[3]=(H[3]+d)>>>0;
}
// Build the glue padding a hash appends for a message of `msgLen` bytes.
function mdPadding(msgLen, littleEndianLen) {
  const bitLen = BigInt(msgLen) * 8n;
  const padLen = ((56 - (msgLen + 1) % 64) % 64 + 64) % 64;
  const pad = Buffer.alloc(1 + padLen + 8); pad[0] = 0x80;
  if (littleEndianLen) pad.writeBigUInt64LE(bitLen, 1 + padLen); else pad.writeBigUInt64BE(bitLen, 1 + padLen);
  return pad;
}
function stateFromDigest(hex, words, littleEndian) {
  const H = new Uint32Array(words); const b = Buffer.from(hex, 'hex');
  for (let i = 0; i < words; i++) H[i] = littleEndian ? b.readUInt32LE(i*4) : b.readUInt32BE(i*4);
  return H;
}
function digestFromState(H, littleEndian) {
  const out = Buffer.alloc(H.length * 4);
  for (let i = 0; i < H.length; i++) littleEndian ? out.writeUInt32LE(H[i], i*4) : out.writeUInt32BE(H[i], i*4);
  return out.toString('hex');
}
// algo: 'md5'|'sha1'|'sha256'. origHex = H(secret‖message). secretLen+message known as origLen.
export function lengthExtend({ algo = 'sha256', origHex, origLen, append } = {}) {
  const a = String(algo).toLowerCase();
  const spec = { md5: { words: 4, le: true, block: md5Block }, sha1: { words: 5, le: false, block: sha1Block }, sha256: { words: 8, le: false, block: sha256Block } }[a];
  if (!spec) throw new Error('الخوارزمية يجب أن تكون md5 أو sha1 أو sha256.');
  const addBuf = Buffer.from(String(append ?? ''), 'latin1');
  const total = parseInt(origLen, 10);
  if (!(total >= 0)) throw new Error('origLen (طول secret‖message بالبايت) مطلوب.');
  const glue = mdPadding(total, spec.le);                     // padding the original hash consumed
  const prefixLen = total + glue.length;                      // bytes already "hashed" before append (multiple of 64)
  // Continue from the recovered state over: append ‖ finalpadding(for prefixLen+append).
  const H = stateFromDigest(origHex.trim(), spec.words, spec.le);
  const finalPad = mdPadding(prefixLen + addBuf.length, spec.le);
  const tail = Buffer.concat([addBuf, finalPad]);
  for (let off = 0; off < tail.length; off += 64) spec.block(H, tail, off);
  const forgedHex = digestFromState(H, spec.le);
  return { report: `Length-extension (${a}) نجح.\nالبادئة المطلوب إرسالها (suffix = gluepad‖append) hex:\n${Buffer.concat([glue, addBuf]).toString('hex')}\nالهاش المزوّر: ${forgedHex}`,
    evidence: `${forgedHex}\n${Buffer.concat([glue, addBuf]).toString('hex')}`,
    forgedHex, appendedHex: Buffer.concat([glue, addBuf]).toString('hex') };
}

/* ------------------------------------------------------------------ */
/* Substitution cipher — monoalphabetic hill-climb with bigram scoring. */
/* ------------------------------------------------------------------ */

// Top English quadgrams (rank-ordered); hill-climbing on these recovers
// monoalphabetic substitutions far more reliably than bigrams alone.
const QUAD_LIST = 'TION NTHE THER THAT OFTH FTHE THES WITH INTH ATIO OTHE TTHE DTHE INGT ETHE SAND STHE HERE OULD IGHT HAVE HICH WHIC THIS THIN THEY ATTH EVER FROM OUGH WERE HING MENT TING THEI ANDT ABLE VERY WHEN ONTH ESTH NDTH THEM MORE SOME THEC REAT EOFT WOUL SION ANCE THEP NGTH EFOR ENCE OUNT ALLY ATED TIME OFTE EDTH ILLE INGA RTHE ONES ANDA NTER NTIN OUTH ACKT ANDS EARL STAN'.split(' ');
const QUADS = Object.fromEntries(QUAD_LIST.map((q, i) => [q, Math.log((QUAD_LIST.length - i) * 20)]));
const QUAD_FLOOR = Math.log(0.05);
function engScore(text) {
  const t = text.toUpperCase().replace(/[^A-Z]/g, '');
  if (t.length < 4) return -1e9;
  let s = 0;
  for (let i = 0; i + 4 <= t.length; i++) { const q = t.slice(i, i + 4); s += QUADS[q] ?? QUAD_FLOOR; }
  return s;
}
function applyKey(text, key) { // key: 26-char mapping cipher→plain (index by cipher letter)
  return text.replace(/[A-Za-z]/g, ch => { const up = ch <= 'Z'; const p = key[(ch.toUpperCase().charCodeAt(0)) - 65]; return up ? p : p.toLowerCase(); });
}
export function substitution({ data, flagFormat } = {}) {
  const text = String(data ?? '');
  const re = buildFlagRegex(flagFormat);
  const letters = text.toUpperCase().replace(/[^A-Z]/g, '');
  if (letters.length < 20) throw new Error('نص قصير جداً لكسر الاستبدال.');
  // Seed key by frequency order (cipher freq → English ETAOIN...).
  const ETAOIN = 'ETAOINSHRDLCUMWFGYPBVKJXQZ';
  const freq = new Array(26).fill(0); for (const ch of letters) freq[ch.charCodeAt(0) - 65]++;
  const cipherOrder = [...Array(26).keys()].sort((a, b) => freq[b] - freq[a]);
  let key = new Array(26);
  cipherOrder.forEach((c, i) => { key[c] = ETAOIN[i]; });
  let bestScore = engScore(applyKey(letters, key));
  // Deterministic hill-climb with restarts (LCG randomness for reproducibility).
  let seed = 0x2545f491; const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
  let globalBest = key.slice(), globalScore = bestScore;
  for (let restart = 0; restart < 6; restart++) {
    let improved = true;
    while (improved) {
      improved = false;
      for (let a = 0; a < 26; a++) for (let b = a + 1; b < 26; b++) {
        const trial = key.slice(); [trial[a], trial[b]] = [trial[b], trial[a]];
        const sc = engScore(applyKey(letters, trial));
        if (sc > bestScore) { bestScore = sc; key = trial; improved = true; }
      }
    }
    if (bestScore > globalScore) { globalScore = bestScore; globalBest = key.slice(); }
    // random restart
    key = globalBest.slice();
    for (let i = 0; i < 8; i++) { const a = Math.floor(rnd() * 26), b = Math.floor(rnd() * 26); [key[a], key[b]] = [key[b], key[a]]; }
    bestScore = engScore(applyKey(letters, key));
  }
  const plain = applyKey(text, globalBest);
  const hit = findFlag(plain, re);
  return { report: `كسر الاستبدال (أفضل تخمين):\n${plain.slice(0, 300)}${hit ? `\n🏁 ${hit}` : ''}`, evidence: `${hit || ''}\n${plain}` };
}

/* ------------------------------------------------------------------ */
/* Block/stream-cipher weaknesses: ECB detection, many-time-pad,       */
/* discrete log (weak Diffie-Hellman).                                 */
/* ------------------------------------------------------------------ */

export function ecbDetect({ dataHex, data, blockSize = 16 } = {}) {
  const buf = dataHex ? Buffer.from(String(dataHex).replace(/[^0-9a-f]/gi, ''), 'hex') : Buffer.from(String(data ?? ''), 'latin1');
  const bs = Math.min(Math.max(parseInt(blockSize, 10) || 16, 4), 64);
  const counts = new Map();
  for (let i = 0; i + bs <= buf.length; i += bs) { const b = buf.subarray(i, i + bs).toString('hex'); counts.set(b, (counts.get(b) || 0) + 1); }
  const total = counts.size ? [...counts.values()].reduce((a, c) => a + c, 0) : 0;
  const dups = [...counts.entries()].filter(([, n]) => n > 1);
  return { report: dups.length
      ? `⚠ نمط ECB محتمل: ${dups.length} كتلة مكرّرة من ${total} (حجم الكتلة ${bs}). المكرّرة: ${dups.slice(0, 5).map(([b, n]) => `${b.slice(0, 16)}…×${n}`).join(', ')}`
      : `لا كتل مكرّرة عند حجم ${bs} — غالباً ليس ECB (أو النص قصير/عشوائي).`,
    evidence: dups.map(([b, n]) => `${b} x${n}`).join('\n') };
}

// Many-time pad: several ciphertexts XOR'd with the SAME keystream (nonce reuse).
export function manyTimePad({ ciphertexts, flagFormat } = {}) {
  const list = (Array.isArray(ciphertexts) ? ciphertexts : String(ciphertexts ?? '').split(/[\s,;]+/).filter(Boolean))
    .map(h => Buffer.from(String(h).replace(/[^0-9a-f]/gi, ''), 'hex')).filter(b => b.length);
  if (list.length < 2) throw new Error('أعطِ نصّين مشفّرين على الأقل (hex) بنفس المفتاح.');
  // English letter/space frequency weights — the correct key byte turns the
  // ENGLISH majority of a column into common letters+space, outvoting any
  // minority message (e.g. the flag) so the shared keystream is recovered right.
  const FREQ = { 32: 15, 69: 12.7, 84: 9, 65: 8.2, 79: 7.5, 73: 7, 78: 6.7, 83: 6.3, 72: 6.1, 82: 6, 68: 4.3, 76: 4, 85: 2.8, 67: 2.8, 77: 2.4, 87: 2.4, 70: 2.2, 71: 2, 89: 2, 80: 1.9, 66: 1.5, 86: 1, 75: 0.8, 74: 0.15, 88: 0.15, 81: 0.1, 90: 0.07 };
  const maxLen = Math.max(...list.map(b => b.length));
  const key = Buffer.alloc(maxLen);
  for (let pos = 0; pos < maxLen; pos++) {
    let best = { score: -1e9, k: 0 };
    for (let k = 0; k < 256; k++) {
      let score = 0, valid = true;
      for (const ct of list) {
        if (pos >= ct.length) continue;
        const p = ct[pos] ^ k;
        if (!((p >= 0x20 && p <= 0x7e) || p === 0x0a || p === 0x09)) { valid = false; break; }
        const up = (p >= 0x61 && p <= 0x7a) ? p - 32 : p;     // fold case for freq lookup
        score += FREQ[up] ?? 0.2;
      }
      if (valid && score > best.score) best = { score, k };
    }
    key[pos] = best.k;
  }
  const decryptAll = () => list.map(ct => { const o = Buffer.alloc(ct.length); for (let i = 0; i < ct.length; i++) o[i] = ct[i] ^ key[i]; return o.toString('latin1'); });
  const re = buildFlagRegex(flagFormat);
  // Crib-drag the flag wrapper to lock the keystream exactly where the flag sits
  // (statistical recovery can miss rare chars like '{' '}' — the crib fixes them).
  const cribMatch = String(flagFormat || '').match(/^([A-Za-z0-9_]+)\\?\{/);
  const crib = cribMatch ? cribMatch[1] + '{' : 'flag{';
  for (const ct of list) {
    for (let off = 0; off + crib.length <= ct.length; off++) {
      const saved = []; for (let i = 0; i < crib.length; i++) { saved.push(key[off + i]); key[off + i] = ct[off + i] ^ crib.charCodeAt(i); }
      // If the other messages stay printable at these positions, the placement is real.
      let ok = true;
      for (const other of list) { for (let i = off; i < off + crib.length && i < other.length; i++) { const p = other[i] ^ key[i]; if (!((p >= 0x20 && p <= 0x7e) || p === 0x0a)) { ok = false; break; } } if (!ok) break; }
      const hit = ok && decryptAll().map(o => findFlag(o, re)).find(Boolean);
      if (ok && hit) return { report: `✔ مفتاح التدفّق مُستعاد (crib "${crib}").\n🏁 ${hit}`, evidence: `${hit}\n${decryptAll().join('\n')}` };
      for (let i = 0; i < crib.length; i++) key[off + i] = saved[i];   // revert
    }
  }
  const outs = decryptAll(); const hit = outs.map(o => findFlag(o, re)).find(Boolean);
  return { report: `مفتاح التدفّق المُستعاد (hex): ${key.toString('hex').slice(0, 120)}\n${outs.map((o, i) => `[${i}] ${o}`).join('\n').slice(0, 600)}${hit ? `\n🏁 ${hit}` : ''}`,
    evidence: `${hit || ''}\n${outs.join('\n')}` };
}

// Discrete log g^x ≡ h (mod p) via Baby-step Giant-step. Weak Diffie-Hellman.
// Baby-step giant-step for g^x ≡ h in a (sub)group of known order `ord` mod P.
function bsgs(G, H, P, ord) {
  const m = isqrt(ord) + 1n;
  if (m > 6_000_000n) throw new Error('حجم المجموعة الفرعية أكبر من قدرة BSGS.');
  const table = new Map(); let e = 1n;
  for (let j = 0n; j < m; j++) { if (!table.has(e.toString())) table.set(e.toString(), j); e = (e * G) % P; }
  const factor = modpow(modinv(G, P), m, P);
  let gamma = ((H % P) + P) % P;
  for (let i = 0n; i < m; i++) {
    const j = table.get(gamma.toString());
    if (j !== undefined) return (i * m + j) % ord;
    gamma = (gamma * factor) % P;
  }
  return null;
}
export function discreteLog({ g, h, p, order } = {}) {
  const G = toBigInt(g), H = toBigInt(h), P = toBigInt(p);
  const N = (order != null && String(order).trim()) ? toBigInt(order) : P - 1n;
  const verify = x => (x !== null && modpow(G, x, P) === ((H % P) + P) % P);
  // Plain BSGS when the order is small enough.
  if (isqrt(N) + 1n <= 6_000_000n) {
    const x = bsgs(G, H, P, N);
    if (verify(x)) return { report: `✔ اللوغاريتم المنفصل x = ${x} (BSGS، تحقّق: g^x mod p = h).`, evidence: `${x}` };
  }
  // Pohlig–Hellman: if the order is smooth, solve per prime-power subgroup + CRT.
  const factors = factorize(N, 8_000);
  const prime = [...new Set(factors.map(String))].map(BigInt);
  const congR = [], congM = [];
  for (const pr of prime) {
    let e = 0n, t = N; while (t % pr === 0n) { t /= pr; e++; }
    const pe = pr ** e;                                  // prime power dividing N
    if (isqrt(pr) + 1n > 6_000_000n) throw new Error('عامل أوّلي كبير جداً في الرتبة — الرتبة ليست ملساء بما يكفي.');
    // Solve x mod p^e digit by digit in base pr.
    let x = 0n, gamma = modpow(G, N / pr, P);
    for (let k = 0n; k < e; k++) {
      const hk = modpow(modpow(G, x, P) === 0n ? 0n : (H * modinv(modpow(G, x, P), P)) % P, N / (pr ** (k + 1n)), P);
      const dk = bsgs(gamma, hk, P, pr);
      if (dk === null) throw new Error('فشل Pohlig–Hellman في مجموعة فرعية.');
      x += dk * (pr ** k);
    }
    congR.push(((x % pe) + pe) % pe); congM.push(pe);
  }
  const [x] = crtCombine(congR, congM);
  if (verify(x)) return { report: `✔ اللوغاريتم المنفصل x = ${x} (Pohlig–Hellman، رتبة ملساء).`, evidence: `${x}` };
  throw new Error('لم يُعثر على اللوغاريتم المنفصل (الرتبة غير ملساء وكبيرة).');
}

/* ------------------------------------------------------------------ */
/* Elliptic-curve discrete log (weak ECC): k·G = Q on y²=x³+ax+b mod p */
/* via Baby-step Giant-step. For small / smooth-order curves (CTF).    */
/* ------------------------------------------------------------------ */

// Short-Weierstrass point ops over F_p. Point: null = identity, or [x, y] (BigInt).
function ecAdd(P, Q, a, p) {
  if (P === null) return Q;
  if (Q === null) return P;
  const [x1, y1] = P, [x2, y2] = Q;
  if (x1 === x2 && (y1 + y2) % p === 0n) return null;
  let m;
  if (x1 === x2 && y1 === y2) m = (3n * x1 * x1 + a) * modinv(2n * y1 % p === 0n ? p : (2n * y1), p) % p;
  else m = ((y2 - y1 + p) % p) * modinv(((x2 - x1) % p + p) % p, p) % p;
  m = ((m % p) + p) % p;
  const x3 = ((m * m - x1 - x2) % p + p) % p;
  const y3 = ((m * (x1 - x3) - y1) % p + p) % p;
  return [x3, y3];
}
function ecMul(k, P, a, p) {
  let R = null, base = P; k = ((k % (p * p)) + (p * p)) % (p * p); // k non-negative
  while (k > 0n) { if (k & 1n) R = ecAdd(R, base, a, p); base = ecAdd(base, base, a, p); k >>= 1n; }
  return R;
}
const ecKey = P => P === null ? 'O' : `${P[0]},${P[1]}`;
export function eccSolve({ p, a, b, Gx, Gy, Qx, Qy, order } = {}) {
  const P = toBigInt(p), A = toBigInt(a ?? 0), B = toBigInt(b ?? 0);
  const G = [toBigInt(Gx), toBigInt(Gy)], Q = [toBigInt(Qx), toBigInt(Qy)];
  // sanity: both points on the curve
  const onCurve = pt => ((pt[1] * pt[1] - (pt[0] * pt[0] * pt[0] + A * pt[0] + B)) % P + P) % P === 0n;
  if (!onCurve(G) || !onCurve(Q)) throw new Error('نقطة ليست على المنحنى — تحقّق من p/a/b/النقاط.');
  const N = (order != null && String(order).trim()) ? toBigInt(order) : P + 1n + 2n * isqrt(P); // Hasse upper bound if order unknown
  const m = isqrt(N) + 1n;
  if (m > 5_000_000n) throw new Error('رتبة المنحنى أكبر من قدرة BSGS هنا.');
  // baby steps: j·G
  const table = new Map(); let jg = null;
  for (let j = 0n; j <= m; j++) { table.set(ecKey(jg), j); jg = ecAdd(jg, G, A, P); }
  // giant steps: Q - i·(m·G)
  const mG = ecMul(m, G, A, P);
  const negmG = mG === null ? null : [mG[0], (P - mG[1]) % P];
  let gamma = Q;
  for (let i = 0n; i <= m; i++) {
    const hit = table.get(ecKey(gamma));
    if (hit !== undefined) { const k = (i * m + hit); return { report: `✔ ECDLP: k = ${k} (تحقّق: k·G = ${ecKey(ecMul(k, G, A, P))}, Q = ${ecKey(Q)})`, evidence: `${k}` }; }
    gamma = ecAdd(gamma, negmG, A, P);
  }
  throw new Error('لم يُعثر على ECDLP ضمن الحدود.');
}

/* ------------------------------------------------------------------ */
/* Number-theory toolkit: CRT, modular sqrt (Tonelli–Shanks), Rabin.   */
/* ------------------------------------------------------------------ */

// Combine x ≡ rs[i] (mod ms[i]) for pairwise-coprime moduli.
function crtCombine(rs, ms) {
  let R = ((rs[0] % ms[0]) + ms[0]) % ms[0], M = ms[0];
  for (let i = 1; i < ms.length; i++) {
    const mi = ms[i];
    const inv = modinv(((M % mi) + mi) % mi, mi);     // throws if not coprime
    const t = ((((rs[i] - R) % mi) + mi) % mi) * inv % mi;
    R = R + M * t; M = M * mi; R = ((R % M) + M) % M;
  }
  return [R, M];
}
export function crtSolve({ remainders, moduli, r, m } = {}) {
  const rs = (Array.isArray(remainders) ? remainders : String(remainders ?? r ?? '').match(/-?\d+/g) || []).map(toBigInt);
  const ms = (Array.isArray(moduli) ? moduli : String(moduli ?? m ?? '').match(/\d+/g) || []).map(toBigInt);
  if (rs.length < 2 || rs.length !== ms.length) throw new Error('أعطِ قائمتي بواقٍ ومقاييس متساويتي الطول (≥2).');
  const [R, M] = crtCombine(rs, ms);
  return { report: `CRT: x ≡ ${R} (mod ${M})`, evidence: `${R}\n${M}` };
}
// Modular square root mod prime p (Tonelli–Shanks). Returns a root or null.
function modsqrt(n, p) {
  n = ((n % p) + p) % p;
  if (n === 0n) return 0n;
  if (p === 2n) return n;
  if (modpow(n, (p - 1n) / 2n, p) !== 1n) return null;      // non-residue
  if (p % 4n === 3n) return modpow(n, (p + 1n) / 4n, p);
  let q = p - 1n, s = 0n; while ((q & 1n) === 0n) { q >>= 1n; s++; }
  let z = 2n; while (modpow(z, (p - 1n) / 2n, p) !== p - 1n) z++;
  let m = s, c = modpow(z, q, p), t = modpow(n, q, p), r = modpow(n, (q + 1n) / 2n, p);
  while (t !== 1n) {
    let i = 0n, tt = t; while (tt !== 1n) { tt = tt * tt % p; i++; if (i === m) return null; }
    const b = modpow(c, 1n << (m - i - 1n), p); m = i; c = b * b % p; t = t * c % p; r = r * b % p;
  }
  return r;
}
// Rabin decryption: c = m² mod n, n = p·q. Returns all four square roots.
export function rabinSolve({ n, c, p, q, flagFormat } = {}) {
  const N = toBigInt(n), C = toBigInt(c);
  let P, Q;
  if (p && q) { P = toBigInt(p); Q = toBigInt(q); }
  else { const fs = factorize(N); if (fs.length !== 2) throw new Error('Rabin يتطلب n = p·q (عاملين أوّليين).'); [P, Q] = fs; }
  const mp = modsqrt(C, P), mq = modsqrt(C, Q);
  if (mp === null || mq === null) throw new Error('لا جذر تربيعي نمطي — تحقّق من c و n.');
  const re = buildFlagRegex(flagFormat);
  const roots = new Set();
  for (const a of [mp, P - mp]) for (const b of [mq, Q - mq]) {
    const [R] = crtCombine([a, b], [P, Q]);
    roots.add(R);
  }
  const texts = [...roots].map(R => bigintToBytes(R).toString('latin1'));
  const hit = texts.map(t => findFlag(t, re)).find(Boolean);
  return { report: `Rabin — الجذور الأربعة:\n${texts.map(t => t.replace(/[^\x20-\x7e]/g, '.')).join('\n')}${hit ? `\n🏁 ${hit}` : ''}`,
    evidence: `${hit || ''}\n${texts.join('\n')}` };
}

/* ------------------------------------------------------------------ */
/* Padding-oracle (CBC) decryption. Given an oracle that reveals whether  */
/* a ciphertext has valid PKCS#7 padding, recover the plaintext with no  */
/* key. `oracle(ctHex) -> Promise<bool>`; the HTTP wiring lives in the    */
/* agent dispatch. Interactive — needs a live oracle, so it's honest     */
/* about the many requests it makes.                                     */
/* ------------------------------------------------------------------ */
export async function paddingOracleDecrypt({ ciphertextHex, blockSize = 16, oracle, onProgress } = {}) {
  if (typeof oracle !== 'function') throw new Error('يلزم oracle(ctHex)->bool.');
  const ct = Buffer.from(String(ciphertextHex).replace(/[^0-9a-f]/gi, ''), 'hex');
  const bs = parseInt(blockSize, 10) || 16;
  if (ct.length % bs !== 0 || ct.length < 2 * bs) throw new Error('طول النص المشفّر غير صالح (يجب مضاعف حجم الكتلة و≥ كتلتين، مع IV).');
  const nblocks = ct.length / bs;
  const plain = Buffer.alloc(ct.length - bs);
  for (let blk = 1; blk < nblocks; blk++) {
    const prev = ct.subarray((blk - 1) * bs, blk * bs);
    const cur = ct.subarray(blk * bs, (blk + 1) * bs);
    const inter = Buffer.alloc(bs);              // D(cur): intermediate state
    const forged = Buffer.alloc(bs);
    for (let pad = 1; pad <= bs; pad++) {
      const idx = bs - pad;
      for (let i = idx + 1; i < bs; i++) forged[i] = inter[i] ^ pad;
      let found = false;
      for (let g = 0; g < 256; g++) {
        forged[idx] = g;
        if (await oracle(Buffer.concat([forged, cur]).toString('hex'))) {
          if (pad === 1) {                         // guard: ensure it's really pad=0x01
            const t2 = Buffer.from(forged); t2[idx - 1] ^= 0xff;
            if (!(await oracle(Buffer.concat([t2, cur]).toString('hex')))) continue;
          }
          inter[idx] = g ^ pad; found = true; break;
        }
      }
      if (!found) throw new Error(`لا بايت padding صالح عند الكتلة ${blk} الموضع ${idx} — تحقّق من كاشف صحّة الـpadding.`);
    }
    for (let i = 0; i < bs; i++) plain[(blk - 1) * bs + i] = inter[i] ^ prev[i];
    if (typeof onProgress === 'function') try { onProgress(blk, nblocks - 1); } catch { /* ignore */ }
  }
  // strip PKCS#7 padding
  const padLen = plain[plain.length - 1];
  const out = (padLen >= 1 && padLen <= bs) ? plain.subarray(0, plain.length - padLen) : plain;
  return { plaintext: out };
}

/* ------------------------------------------------------------------ */
/* JWT (web/crypto): decode, alg=none forge, weak-secret brute.        */
/* ------------------------------------------------------------------ */

const b64urlDecode = s => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, ''), 'base64').toString('utf8');
const b64url = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const JWT_SECRETS = ['secret','password','123456','key','jwt','admin','changeme','your-256-bit-secret','secretkey','s3cr3t','private','token','test','flag'];
export function jwtTool({ token, secrets } = {}) {
  const t = String(token || '').trim();
  const parts = t.split('.');
  if (parts.length < 2) throw new Error('رمز JWT غير صالح (يجب 3 أجزاء مفصولة بنقاط).');
  let header, payload;
  try { header = b64urlDecode(parts[0]); payload = b64urlDecode(parts[1]); } catch { throw new Error('تعذّر فك ترويسة/حمولة JWT.'); }
  const lines = [`[header] ${header}`, `[payload] ${payload}`];
  // alg=none forgery (a classic bypass).
  const noneHeader = b64url('{"alg":"none","typ":"JWT"}');
  lines.push(`تزوير alg=none: ${noneHeader}.${parts[1]}.`);
  // Brute HS256 secret.
  const list = [...(Array.isArray(secrets) ? secrets.map(String) : String(secrets || '').split(/[\s,]+/).filter(Boolean)), ...JWT_SECRETS];
  let found = null;
  const signingInput = `${parts[0]}.${parts[1]}`;
  for (const sec of list) {
    const sig = b64url(createHmac('sha256', sec).update(signingInput).digest());
    if (parts[2] && sig === parts[2]) { found = sec; break; }
  }
  if (found) lines.push(`🔑 السر الضعيف لتوقيع HS256: "${found}"`);
  return { report: lines.join('\n'), evidence: `${header}\n${payload}` };
}

/* ------------------------------------------------------------------ */
/* Hash cracking (crypto): identify + dictionary for md5/sha1/sha256.  */
/* ------------------------------------------------------------------ */

const COMMON_WORDS = ['password','123456','admin','letmein','qwerty','root','toor','flag','secret','welcome','monkey','dragon','test','hello','abc123','iloveyou','000000','password1','1234','pass','ctf','shadow','master','ninja','hunter','sunshine','trustno1','superman','football','baseball','princess','login','starwars','whatever','freedom','batman','passw0rd','zxcvbn'];
export function hashCrack({ hash, wordlist, flagFormat } = {}) {
  const h = String(hash || '').trim().toLowerCase().replace(/^0x/, '');
  const algByLen = { 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' };
  const alg = algByLen[h.length];
  if (!alg) throw new Error(`طول الهاش (${h.length}) لا يطابق md5/sha1/sha256/sha512.`);
  const words = [...(Array.isArray(wordlist) ? wordlist.map(String) : String(wordlist || '').split(/[\s,\n]+/).filter(Boolean)), ...COMMON_WORDS];
  const re = buildFlagRegex(flagFormat);
  // A flag is often PREFIX{cracked_word}; offer that wrapping when a prefix format is set.
  // Accept both "CTF{" and a regex source "CTF\{" (autoSolve passes the regex source).
  const wrapMatch = String(flagFormat || '').match(/^([A-Za-z0-9_]+)\\?\{/);
  for (const w of [...new Set(words)]) {
    if (createHash(alg).update(w).digest('hex') === h) {
      const wrapped = wrapMatch ? `${wrapMatch[1]}{${w}}` : null;
      const hit = findFlag(w, re) || (wrapped && findFlag(wrapped, re)) || null;
      return { report: `✔ ${alg}("${w}") = الهاش. النص الأصلي: ${w}${hit ? `\n🏁 ${hit}` : ''}`, evidence: `${hit || ''}\n${w}${wrapped ? `\n${wrapped}` : ''}` };
    }
  }
  return { report: `لم يُكسر ${alg} بالقائمة (${words.length} كلمة). زوّدني بقائمة كلمات أكبر (wordlist).`, evidence: '' };
}

/* ------------------------------------------------------------------ */
/* Credential recovery — بعض أجوبة CTF اسم مستخدم/كلمة سر لا CTF{...}.  */
/* يستخرج بيانات اعتماد تظهر حرفياً في المُدخل (أو تُفكّ منه عكسياً)،     */
/* ويكسر أزواج user:hash بقاموس مع إثبات إعادة التجزئة. لا يلفّق أبداً:   */
/* كل بيان إمّا موجود نصاً أو مُثبت بأنّ md5/sha(كلمة_السر)==الهاش.       */
/* ------------------------------------------------------------------ */
export function extractCredentials({ data = '', file = null, wordlist } = {}) {
  const text = String(data || '');
  let fromFile = '';
  if (file) { try { const b = Buffer.isBuffer(file) ? file : Buffer.from(file); fromFile = extractStrings(b, 4).join('\n'); } catch { /* ignore */ } }
  const hay = `${text}\n${fromFile}`;
  const creds = [];
  const seen = new Set();
  const add = c => { const k = `${c.username || ''}\u0000${c.password ?? ''}\u0000${c.source}`; if (!seen.has(k)) { seen.add(k); creds.push(c); } };
  const algByLen = { 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' };
  const words = [...new Set([...(Array.isArray(wordlist) ? wordlist.map(String) : String(wordlist || '').split(/[\s,\n]+/).filter(Boolean)), ...COMMON_WORDS])];
  const crack = hsh => { const alg = algByLen[hsh.length]; if (!alg) return null; for (const w of words) if (createHash(alg).update(w).digest('hex') === hsh) return { alg, word: w }; return null; };

  // 1) HTTP Basic: Authorization: Basic base64(user:pass) — فكّ عكسي قابل للإثبات.
  for (const m of hay.matchAll(/Authorization\s*:\s*Basic\s+([A-Za-z0-9+/=]{4,})/gi)) {
    try { const dec = Buffer.from(m[1], 'base64').toString('utf8'); const i = dec.indexOf(':');
      if (i > 0 && /^[\x20-\x7e]+$/.test(dec)) add({ username: dec.slice(0, i), password: dec.slice(i + 1), source: 'HTTP Basic', proof: `base64 → "${dec}"` }); } catch { /* ignore */ }
  }
  // 2) بيانات اعتماد داخل رابط: proto://user:pass@host
  for (const m of hay.matchAll(/[a-z][a-z0-9+.-]{1,9}:\/\/([^\s:@/]+):([^\s@/]+)@/gi)) {
    try { add({ username: decodeURIComponent(m[1]), password: decodeURIComponent(m[2]), source: 'رابط (URL)' }); } catch { /* ignore */ }
  }
  // 3) بروتوكول نصّي: USER x ... PASS y (FTP/POP/Telnet)
  { const u = hay.match(/(?:^|\n)\s*USER\s+(\S+)/i), p = hay.match(/(?:^|\n)\s*PASS\s+(\S+)/i);
    if (u && p) add({ username: u[1], password: p[1], source: 'بروتوكول نصّي (USER/PASS)' }); }
  // 4) حقول موسومة: username/login + password/pass/pwd
  { const label = names => { const m = hay.match(new RegExp(`\\b(?:${names})\\b\\s*[:=]\\s*["']?([^\\s"',;}]{1,128})`, 'i')); return m ? m[1] : null; };
    const u = label('username|user(?:name)?|login|uid'), p = label('password|passwd|pass|pwd');
    if (u && p) add({ username: u, password: p, source: 'حقول موسومة' });
    else if (p) add({ password: p, source: 'حقل كلمة سر موسوم' }); }
  // 5) كائن JSON: "username":"x", ... "password":"y"
  for (const m of hay.matchAll(/"(?:user(?:name)?|login)"\s*:\s*"([^"]{1,128})"[\s\S]{0,120}?"(?:pass(?:word)?|pwd)"\s*:\s*"([^"]{1,128})"/gi))
    add({ username: m[1], password: m[2], source: 'JSON' });
  // 6) أزواج user:hash (تسريب قاعدة بيانات / shadow) — كسر بقاموس + إثبات.
  for (const m of hay.matchAll(/(?:^|\n|[\s,;|])([A-Za-z0-9_.@-]{1,64})\s*[:|]\s*([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})(?![0-9a-fA-F])/g)) {
    const r = crack(m[2].toLowerCase());
    if (r) add({ username: m[1], password: r.word, source: `هاش ${r.alg} مكسور`, proof: `${r.alg}("${r.word}") == ${m[2].toLowerCase()}` });
  }
  // 7) هاش مجرّد بلا اسم — كسر مع إثبات (فقط إن لم نجد كلمة سر بعد).
  if (!creds.some(c => c.password)) {
    for (const m of hay.matchAll(/\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})\b/g)) {
      const r = crack(m[1].toLowerCase());
      if (r) { add({ password: r.word, source: `هاش ${r.alg} مكسور`, proof: `${r.alg}("${r.word}") == ${m[1].toLowerCase()}` }); break; }
    }
  }
  const lines = creds.map(c => `${c.username != null ? `👤 ${c.username}   ` : ''}🔑 ${c.password ?? '(—)'}   — ${c.source}${c.proof ? `  [${c.proof}]` : ''}`);
  return {
    found: creds.length > 0,
    credentials: creds,
    report: creds.length
      ? `🔐 بيانات اعتماد مُستخرَجة (كلها موجودة حرفياً أو مُثبتة بإعادة التجزئة):\n${lines.join('\n')}`
      : 'لم أجد بيانات اعتماد قابلة للإثبات في المُدخل.',
    evidence: creds.map(c => `${c.username != null ? c.username + ':' : ''}${c.password ?? ''}`).join('\n'),
  };
}

/* ------------------------------------------------------------------ */
/* File / forensics analysis                                           */
/* ------------------------------------------------------------------ */

const MAGIC = [
  [[0x89,0x50,0x4e,0x47], 'PNG image'], [[0xff,0xd8,0xff], 'JPEG image'],
  [[0x47,0x49,0x46,0x38], 'GIF image'], [[0x50,0x4b,0x03,0x04], 'ZIP / Office / JAR'],
  [[0x50,0x4b,0x05,0x06], 'ZIP (empty)'], [[0x25,0x50,0x44,0x46], 'PDF document'],
  [[0x7f,0x45,0x4c,0x46], 'ELF executable'], [[0x4d,0x5a], 'DOS/PE executable'],
  [[0x1f,0x8b], 'GZIP stream'], [[0x42,0x5a,0x68], 'BZIP2 stream'],
  [[0x37,0x7a,0xbc,0xaf], '7-Zip archive'], [[0x52,0x61,0x72,0x21], 'RAR archive'],
  [[0x75,0x73,0x74,0x61,0x72], 'TAR archive'], [[0x49,0x49,0x2a,0x00], 'TIFF image'],
  [[0x4f,0x67,0x67,0x53], 'OGG media'], [[0x52,0x49,0x46,0x46], 'RIFF (WAV/AVI)'],
  [[0xca,0xfe,0xba,0xbe], 'Java class / Mach-O'], [[0x43,0x57,0x53], 'SWF (compressed)'],
];
// Signatures worth flagging when they appear *inside* a file (embedded / appended).
const EMBED_SIG = [
  [[0x50,0x4b,0x03,0x04], 'ZIP'], [[0x89,0x50,0x4e,0x47], 'PNG'], [[0xff,0xd8,0xff], 'JPEG'],
  [[0x1f,0x8b,0x08], 'GZIP'], [[0x42,0x5a,0x68], 'BZIP2'], [[0x25,0x50,0x44,0x46], 'PDF'],
  [[0x37,0x7a,0xbc,0xaf], '7Z'], [[0x52,0x61,0x72,0x21], 'RAR'],
];

function startsWith(buf, sig, at = 0) {
  if (at + sig.length > buf.length) return false;
  for (let i = 0; i < sig.length; i++) if (buf[at + i] !== sig[i]) return false;
  return true;
}

export function extractStrings(buf, min = 4) {
  const out = []; let cur = '';
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) { cur += String.fromCharCode(b); }
    else { if (cur.length >= min) out.push(cur); cur = ''; }
  }
  if (cur.length >= min) out.push(cur);
  return out;
}

// Analyze a raw file buffer. Returns a human-readable report plus the full
// strings dump (used as evidence so a flag inside the file can be verified).
export function analyzeFile(buf, flagRegex, filename = 'upload') {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  const lines = [`الملف: ${filename} — الحجم: ${buf.length} بايت`];
  const kind = MAGIC.find(([sig]) => startsWith(buf, sig));
  lines.push(`النوع (من magic bytes): ${kind ? kind[1] : 'غير معروف'}`);
  lines.push(`أول 32 بايت (hex): ${buf.subarray(0, 32).toString('hex').replace(/(..)/g, '$1 ').trim()}`);

  // Embedded / appended signatures (classic stego: a ZIP/PNG tacked onto an image).
  const embeds = [];
  const scanLen = Math.min(buf.length, 4 * 1024 * 1024);
  for (const [sig, name] of EMBED_SIG) {
    for (let i = 1; i + sig.length <= scanLen; i++) {
      if (startsWith(buf, sig, i)) { embeds.push(`${name} @ offset ${i} (0x${i.toString(16)})`); break; }
    }
  }
  lines.push(embeds.length ? `توقيعات مدمجة/مُلحقة: ${embeds.join('; ')}` : 'لا توجد توقيعات ملفات مدمجة ظاهرة.');

  // PNG: data appended after IEND is a very common hiding spot.
  if (kind && kind[1].startsWith('PNG')) {
    const iend = buf.indexOf(Buffer.from([0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82]));
    if (iend !== -1 && iend + 8 < buf.length)
      lines.push(`⚠ توجد ${buf.length - iend - 8} بايت بعد نهاية PNG (IEND) — غالباً بيانات مخفية.`);
  }

  const strings = extractStrings(buf, 4);
  const flagHits = strings.filter(s => findFlag(s, flagRegex));
  if (flagHits.length) lines.push(`🏁 سلاسل مطابقة لصيغة الـflag: ${flagHits.slice(0, 5).join(' | ')}`);
  const interesting = strings.filter(s => /(flag|ctf|key|secret|pass|pwd|token|http|BEGIN|xxd|base64)/i.test(s) && s.length <= 200);
  lines.push(`عدد السلاسل المقروءة: ${strings.length}. مقتطفات مثيرة للاهتمام:`);
  lines.push(interesting.slice(0, 40).join('\n') || '(لا شيء بارز)');

  const fullStrings = strings.join('\n');
  return {
    report: lines.join('\n'),
    evidence: `${flagHits.join('\n')}\n${fullStrings}`.slice(0, EVIDENCE_CAP),
  };
}

/* ------------------------------------------------------------------ */
/* Experience memory — the agent LEARNS from past solves.              */
/* Each challenge is fingerprinted by which detectors fire; we remember */
/* which technique won for that fingerprint and try it FIRST next time  */
/* (pure speed-up — the flag is still fully recomputed & verified, so a  */
/* learned hint can never produce a wrong answer). Persists via export/  */
/* import so it survives restarts and accumulates across the platform.  */
/* ------------------------------------------------------------------ */

const _experience = new Map();            // fingerprint -> { methods: { name: count } }
export function fingerprintChallenge(text, file) {
  const t = String(text || ''); const f = [];
  if (/\bn\s*[=:]/i.test(t) && /\bc\s*[=:]/i.test(t)) f.push('nec');
  if (((t.match(/\b\d{1,10}\b/g) || []).filter(x => +x <= 0xffffffff).length) >= 624) f.push('ints624');
  if (/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(t)) f.push('jwt');
  if (/\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b|\b[0-9a-f]{128}\b/i.test(t)) f.push('hash');
  const nHex = (t.match(/\b[0-9a-f]{16,}\b/gi) || []).length;
  if (nHex >= 2) f.push('multihex'); else if (nHex === 1) f.push('hex');
  if (/^[A-Za-z0-9+/=_\-\s]+$/.test(t.trim()) && t.trim().length >= 12) f.push('b64ish');
  if (/[A-Za-z]{20,}/.test(t)) f.push('letters');
  if (file) f.push('file');
  return f.sort().join('+') || 'plain';
}
export function recordSolve(fp, method) {
  if (!fp || !method) return;
  const e = _experience.get(fp) || { methods: {} };
  e.methods[method] = (e.methods[method] || 0) + 1;
  _experience.set(fp, e);
}
export function suggestMethods(fp) {
  const e = _experience.get(fp); if (!e) return [];
  return Object.entries(e.methods).sort((a, b) => b[1] - a[1]).map(x => x[0]);
}
// Solution cache: exact challenge → the winning approach (incl. the model's script),
// so a once-solved challenge replays DETERMINISTICALLY on retry (fixes "solved once,
// failed on re-run" caused by LLM non-determinism / rate limits). Replay still
// recomputes + verifies the flag — never a blind stored value.
const _solutions = new Map();           // key -> { flag, method, code }
export function solutionKey(data, flagFormat) {
  return createHash('sha256').update(`${flagFormat || ''}\u0000${String(data || '')}`).digest('hex').slice(0, 32);
}
export function recordSolution(key, sol) { if (key && sol && sol.flag) _solutions.set(key, { flag: sol.flag, method: sol.method || '', code: sol.code || '' }); }
export function recallSolution(key) { return key ? _solutions.get(key) || null : null; }
export function exportExperience() {
  return { v: 2, experience: Object.fromEntries([..._experience.entries()]), solutions: Object.fromEntries([..._solutions.entries()]), learnedTools: Object.fromEntries([..._learnedTools.entries()]) };
}
export function importExperience(obj) {
  if (!obj || typeof obj !== 'object') return;
  const exp = obj.v === 2 && obj.experience ? obj.experience : obj;   // backward-compatible with the old flat format
  for (const [k, v] of Object.entries(exp)) if (v && v.methods && typeof v.methods === 'object') _experience.set(k, { methods: { ...v.methods } });
  if (obj.solutions && typeof obj.solutions === 'object') for (const [k, v] of Object.entries(obj.solutions)) if (v && v.flag) _solutions.set(k, { flag: String(v.flag), method: String(v.method || ''), code: String(v.code || '') });
  if (obj.learnedTools && typeof obj.learnedTools === 'object') for (const [k, v] of Object.entries(obj.learnedTools)) if (v && v.code) _learnedTools.set(k, { code: String(v.code), when: String(v.when || ''), createdAt: Number(v.createdAt) || Date.now() });
}
export function experienceSize() { return _experience.size; }
export function solutionsSize() { return _solutions.size; }

// Self-authored tool registry: the agent can DEFINE a reusable solver (general
// JavaScript that reads the challenge from `data` and prints the flag) for a kind
// of challenge it hasn't a built-in for. These persist and are auto-tried by
// autoSolve on matching future challenges — so new challenge types get solved
// without anyone editing the codebase. Learned tools run in the same sandbox and
// their output is always verified, so they can never produce a fabricated flag.
const _learnedTools = new Map();        // name -> { code, when, createdAt }
export function defineLearnedTool(name, code, when = '') {
  const nm = String(name || '').trim().replace(/[^A-Za-z0-9_-]/g, '').slice(0, 48);
  if (!nm) throw new Error('اسم الأداة مطلوب (أحرف/أرقام).');
  if (!code || !String(code).trim()) throw new Error('كود الأداة مطلوب.');
  if (String(code).length > 20000) throw new Error('كود الأداة طويل جداً.');
  _learnedTools.set(nm, { code: String(code), when: String(when || ''), createdAt: Date.now() });
  return nm;
}
export function listLearnedTools() { return [..._learnedTools.entries()].map(([name, v]) => ({ name, ...v })); }
export function learnedToolsSize() { return _learnedTools.size; }
const _safeTest = (src, text) => { if (!src) return true; try { return new RegExp(src, 'i').test(text); } catch { return text.includes(src); } };

/* ------------------------------------------------------------------ */
/* autoSolve — the "throw everything at it" engine.                    */
/* Fingerprints the input and runs every applicable deterministic      */
/* attack by itself (experience-ordered), so most crypto/encoding/      */
/* forensics challenges are solved with zero help from the model.      */
/* ------------------------------------------------------------------ */

const pick = (text, reg) => { const m = String(text).match(reg); return m ? m[1] : null; };

export function autoSolve({ data = '', file = null, flagFormat } = {}) {
  const re = buildFlagRegex(flagFormat);
  const fmt = re.source;
  const text = String(data || '');
  const tried = [];
  // Run a tool, return its real flag hit (or null) — the flag is always re-derived
  // from the tool's actual output, so nothing here can fabricate an answer.
  const hitOf = fn => { try { const r = fn() || {}; return findFlag(r.evidence || '', re) || findFlag(r.report || '', re) || null; } catch { return null; } };

  // Detectors computed once.
  const n = pick(text, /\bn\s*[=:]\s*(0x[0-9a-f]+|\d{3,})/i);
  const e = pick(text, /\be\s*[=:]\s*(0x[0-9a-f]+|\d+)/i);
  const c = pick(text, /\bc\s*[=:]\s*(0x[0-9a-f]+|\d{3,})/i);
  const ctHex = pick(text, /(?:ct|cipher(?:text)?)\s*[=:]?\s*["']?([0-9a-f]{8,})/i);
  const ints = (text.match(/\b\d{1,10}\b/g) || []).map(Number).filter(x => x >= 0 && x <= 0xffffffff);
  const jwt = text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/);
  const hsh = text.match(/\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b|\b[0-9a-f]{128}\b/i);
  const tokenSet = [...new Set([text.trim(), ...text.split(/[\s,]+/).filter(t => t.length >= 8)].slice(0, 25))];
  const hexBlob = (text.match(/\b[0-9a-f]{16,}\b/i) || [])[0];
  const hexBlobs = text.match(/\b[0-9a-f]{16,}\b/gi) || [];
  const buf = file ? (Buffer.isBuffer(file) ? file : Buffer.from(file)) : null;

  // Each runner returns a verified flag string or null.
  const runners = {
    direct: () => findFlag(text, re),
    rsa: () => (n && c) ? hitOf(() => rsaSolve({ n, e, c })) : null,
    mt19937: () => ints.length >= 624 ? hitOf(() => mt19937Solve({ outputs: ints, count: 32, ciphertextHex: ctHex })) : null,
    jwt: () => jwt ? hitOf(() => jwtTool({ token: jwt[0] })) : null,
    hash: () => hsh ? hitOf(() => hashCrack({ hash: hsh[0], flagFormat: fmt })) : null,
    auto_decode: () => { for (const tok of tokenSet) { const h = hitOf(() => autoDecode({ data: tok, flagFormat: fmt, maxDepth: 4 })); if (h) return h; } return null; },
    'xor-brute': () => (hexBlob && hitOf(() => xorBrute({ dataHex: hexBlob, flagFormat: fmt }))) || hitOf(() => xorBrute({ data: text, flagFormat: fmt })),
    'xor-repeating': () => (hexBlob && hitOf(() => xorRepeating({ dataHex: hexBlob, flagFormat: fmt }))) || hitOf(() => xorRepeating({ data: text, flagFormat: fmt })),
    vigenere: () => hitOf(() => vigenere({ data: text, flagFormat: fmt })),
    affine: () => hitOf(() => affine({ data: text, flagFormat: fmt })),
    substitution: () => /[A-Za-z]{20,}/.test(text) ? hitOf(() => substitution({ data: text, flagFormat: fmt })) : null,
    'many-time-pad': () => hexBlobs.length >= 2 ? hitOf(() => manyTimePad({ ciphertexts: hexBlobs, flagFormat: fmt })) : null,
    file: () => {
      if (!buf) return null;
      const h = hitOf(() => analyzeFile(buf, re)); if (h) return h;
      try { for (const s of extractStrings(buf, 8).slice(0, 200)) { const g = findFlag(s, re) || findFlag(autoDecode({ data: s, flagFormat: fmt, maxDepth: 3 }).evidence || '', re); if (g) return g; } } catch { /* ignore */ }
      return null;
    },
  };
  // Multi-part flags (CTF{A_B_C}) assembled from separately-described sub-challenges.
  const fmtBody = (String(flagFormat || '').match(/\{(.+?)\}/) || [])[1] || '';
  const isMultipart = /[^A-Za-z0-9]/.test(fmtBody) && fmtBody.split(/[^A-Za-z0-9]+/).filter(Boolean).length >= 2;
  runners.multipart = () => { if (!isMultipart) return null; try { const r = multipartSolve({ data: text, flagFormat }); return r.solved ? r.flag : null; } catch { return null; } };
  // Default order (cheap/high-signal first); experience moves proven winners ahead.
  const DEFAULT_ORDER = [...(isMultipart ? ['multipart'] : []), 'direct', 'rsa', 'mt19937', 'jwt', 'hash', 'auto_decode', 'xor-brute', 'xor-repeating', 'vigenere', 'affine', 'substitution', 'many-time-pad', 'file'];
  // Self-authored tools the agent learned earlier — auto-tried on matching inputs,
  // so a challenge type solved once gets solved again with no model involvement.
  const learnedOrder = [];
  for (const lt of listLearnedTools()) {
    if (!_safeTest(lt.when, text)) continue;
    const key = `learned:${lt.name}`;
    runners[key] = () => hitOf(() => runScript({ code: lt.code, data: text, flagFormat: fmt }));
    learnedOrder.push(key);
  }
  const fp = fingerprintChallenge(text, file);
  const order = [...new Set([...suggestMethods(fp).filter(m => runners[m]), ...DEFAULT_ORDER, ...learnedOrder])];

  const done = (flag, method) => { recordSolve(fp, method); return { solved: true, flag, method, fingerprint: fp,
    report: `🏁 autoSolve حلّ التحدي عبر [${method}]${suggestMethods(fp)[0] === method && tried.length === 0 ? ' (من الخبرة السابقة)' : ''}: ${flag}\nجرّب: ${tried.join(', ') || method}`, evidence: `${flag}\n(method:${method})` }; };

  for (const name of order) {
    const hit = runners[name](); tried.push(name + (hit ? ' ✔' : ''));
    if (hit) return done(hit, name);
  }
  return { solved: false, flag: null, fingerprint: fp,
    report: `autoSolve لم يجد flag تلقائياً (بصمة: ${fp}). جرّب: ${tried.join(', ') || '(لا شيء مطابق)'}.`,
    evidence: tried.join('\n') };
}

/* ------------------------------------------------------------------ */
/* Multi-part solver — assembles flags like CTF{A_B_C} where each part  */
/* is a separately-described sub-challenge (base64 / XOR / RSA / …).    */
/* Each part is solved with the right deterministic tool and the pieces */
/* are joined per the flag format. Every exact part (base64/hex/RSA-cube)*/
/* is proven; XOR parts are confirmed by yielding readable English.     */
/* ------------------------------------------------------------------ */
function breakXorRepeat(ct, forcedKs) {
  const score = buf => { let s = 0; for (const b of buf) { if (b === 32 || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)) s += 2; else if (b >= 32 && b <= 126) s += 1; else if (b === 10 || b === 9) s += 0; else return -1e9; } return s; };
  const sizes = forcedKs ? [forcedKs] : [];
  if (!sizes.length) for (let k = 1; k <= 16; k++) sizes.push(k);
  let best = null;
  for (const ks of sizes) {
    const key = Buffer.alloc(ks);
    for (let col = 0; col < ks; col++) {
      let bb = { s: -1e9, k: 0 };
      for (let k = 0; k < 256; k++) { const col2 = []; for (let i = col; i < ct.length; i += ks) col2.push(ct[i] ^ k); const sc = score(Buffer.from(col2)); if (sc > bb.s) bb = { s: sc, k }; }
      key[col] = bb.k;
    }
    const out = Buffer.alloc(ct.length); for (let i = 0; i < ct.length; i++) out[i] = ct[i] ^ key[i % ks];
    const sc = score(out);
    if (sc > -1e9 && (!best || sc / ct.length > best.rate)) best = { key: key.toString('latin1'), plaintext: out.toString('latin1'), rate: sc / ct.length };
  }
  return best;
}
const _SCHEME_WORDS = new Set(['base64', 'base64url', 'base32', 'base58', 'base62', 'base85', 'ascii85', 'hex', 'rot13', 'rot47', 'atbash', 'morse', 'binary', 'decimal', 'reverse', 'caesar', 'xor', 'rsa', 'rabin', 'vigenere', 'affine']);
function solvePart(section) {
  const s = section;
  // Candidate data blobs, excluding the technique keyword itself (e.g. the word "base64").
  const grabBase = (alpha) => (s.match(new RegExp(`[${alpha}]{4,}={0,2}`, 'g')) || [])
    .filter(t => !_SCHEME_WORDS.has(t.toLowerCase().replace(/=+$/, ''))).sort((a, b) => b.length - a.length)[0];
  // RSA
  if (/rsa|\bn\s*=\s*\d/i.test(s) && /\bc\s*=\s*\d/i.test(s)) {
    const n = (s.match(/\bn\s*=\s*(\d+)/i) || [])[1], e = (s.match(/\be\s*=\s*(\d+)/i) || [])[1] || '65537', c = (s.match(/\bc\s*=\s*(\d+)/i) || [])[1];
    const r = rsaSolve({ n, e, c }); const m = (r.evidence.split('\n')[0] || '').trim(); return m;
  }
  // XOR (hex ciphertext)
  if (/\bxor\b/i.test(s)) {
    const hex = (s.match(/[0-9a-f]{20,}/i) || [])[0]; if (!hex) return null;
    const ksM = s.match(/(\d+)\s*(?:بايت|bytes?|أحرف|chars?)/i); const ks = ksM ? parseInt(ksM[1], 10) : 0;
    const br = breakXorRepeat(Buffer.from(hex, 'hex'), ks || undefined); if (!br) return null;
    // Answer is the KEY if the part says so ("هو المفتاح" / "the key itself"), else the plaintext.
    return /المفتاح|\bkey\b/i.test(s) && /نفسه|itself|هو المفتاح|is the key/i.test(s) ? br.key : br.plaintext.trim();
  }
  // Declared encodings (try the named scheme, then its decode).
  const schemes = [['base64url', /base64url/i], ['base64', /base64/i], ['base32', /base32/i], ['base58', /base58/i], ['base62', /base62/i], ['ascii85', /ascii85|base85/i], ['hex', /\bhex\b/i], ['rot13', /rot13/i], ['atbash', /atbash/i], ['morse', /morse|مورس/i], ['binary', /binary|ثنائ/i], ['decimal', /decimal|عشري/i], ['reverse', /reverse|عكس/i]];
  for (const [name, re] of schemes) {
    if (!re.test(s)) continue;
    let blob;
    if (name === 'hex') blob = (s.match(/[0-9a-f]{4,}/gi) || []).sort((a, b) => b.length - a.length)[0];
    else if (name === 'base64' || name === 'base64url') blob = grabBase('A-Za-z0-9+/_\\-');
    else if (name === 'base32') blob = grabBase('A-Z2-7');
    else if (name === 'binary') blob = (s.match(/[01 ]{8,}/g) || []).sort((a, b) => b.length - a.length)[0];
    else if (name === 'decimal') blob = (s.match(/(?:\d{1,3}[\s,]+){3,}\d{1,3}/g) || [])[0];
    else blob = (s.split(/\n/).map(x => x.trim()).filter(Boolean).sort((a, b) => b.length - a.length)[0]);
    try { const out = decode(name, blob || ''); if (out && /[\x20-\x7e]/.test(out)) return out.trim(); } catch { /* try next */ }
  }
  // Caesar: brute shifts, keep most English-looking.
  if (/caesar|قيصر|shift/i.test(s)) {
    const line = s.split(/\n/).map(x => x.trim()).filter(x => /[A-Za-z]{3,}/.test(x)).sort((a, b) => b.length - a.length)[0] || '';
    let best = null; for (let k = 1; k < 26; k++) { const o = decode('rotn', line, String(k)); const sc = (o.match(/[etaoin ]/gi) || []).length; if (!best || sc > best.sc) best = { sc, o }; } return best ? best.o.trim() : null;
  }
  return null;
}
export function multipartSolve({ data, flagFormat } = {}) {
  const fm = String(flagFormat || '').match(/^(.*?\{)(.+?)(\}.*)$/);
  if (!fm) throw new Error('صيغة الفلاج ليست متعددة الأجزاء (مثال: CTF{A_B_C}).');
  const prefix = fm[1], suffix = fm[3], body = fm[2];
  const tokens = body.split(/[^A-Za-z0-9]+/).filter(Boolean);
  const sep = (body.match(/[^A-Za-z0-9]+/) || ['_'])[0];
  if (tokens.length < 2) throw new Error('لم أجد أجزاء متعددة في الصيغة.');
  const text = String(data || '');
  // Locate each part marker (الجزء A / Part A / A: / A)).
  const pos = tokens.map(tok => { const m = text.match(new RegExp(`(?:الجزء|part|section)\\s*${tok}\\b|(?:^|\\n)\\s*${tok}\\s*[:\\)]`, 'i')); return m ? m.index : -1; });
  if (pos.some(p => p < 0)) throw new Error('تعذّر تحديد أقسام كل الأجزاء في النص.');
  const parts = [], report = [];
  for (let i = 0; i < tokens.length; i++) {
    const end = i + 1 < tokens.length ? pos[i + 1] : text.length;
    const section = text.slice(pos[i], end);
    const ans = solvePart(section);
    if (ans == null || ans === '') throw new Error(`تعذّر حل الجزء ${tokens[i]}.`);
    parts.push(ans); report.push(`${tokens[i]} = ${ans}`);
  }
  const flag = prefix + parts.join(sep) + suffix;
  return { solved: true, flag, report: `✔ تجميع متعدّد المراحل:\n${report.join('\n')}\n🏁 ${flag}`, evidence: `${flag}\n${report.join('\n')}` };
}

/* ------------------------------------------------------------------ */
/* Script tool (reversing / custom-crypto category).                   */
/* Runs model-written JavaScript in a locked-down vm context (no        */
/* require/process/network/fs, bounded time) so the agent can REVERSE   */
/* any custom check()/encode() function or do arbitrary math itself —   */
/* the key to custom reversing & bespoke-crypto challenges. For a local,*/
/* operator-run tool; vm is a scoping boundary, not a hostile sandbox.  */
/* ------------------------------------------------------------------ */

export function runScript({ code, data, flagFormat, timeoutMs = 5000 } = {}) {
  if (!code || !String(code).trim()) throw new Error('لم يُعطَ كود لتنفيذه.');
  const re = buildFlagRegex(flagFormat);
  const logs = [];
  const emit = (...a) => logs.push(a.map(x => (typeof x === 'string' ? x : (() => { try { return JSON.stringify(x); } catch { return String(x); } })())).join(' '));
  const hashHelper = algo => input => {
    const buf = Buffer.isBuffer(input) ? input : (Array.isArray(input) ? Buffer.from(input) : Buffer.from(String(input)));
    return [...createHash(algo).update(buf).digest()];
  };
  const sandbox = {
    Buffer, Uint8Array, Uint32Array, Int32Array, Array, Math, Number, String, Boolean,
    JSON, Object, BigInt, parseInt, parseFloat, isNaN, isFinite, TextEncoder, TextDecoder,
    data: data ?? '',
    // Common CTF helpers so model code can derive keys / convert bytes without require().
    sha256: hashHelper('sha256'), sha1: hashHelper('sha1'), md5: hashHelper('md5'), sha512: hashHelper('sha512'),
    hmac: (algo, key, msg) => [...createHmac(String(algo), Buffer.isBuffer(key) ? key : (Array.isArray(key) ? Buffer.from(key) : Buffer.from(String(key)))).update(Buffer.isBuffer(msg) ? msg : (Array.isArray(msg) ? Buffer.from(msg) : Buffer.from(String(msg)))).digest()],
    bytesToHex: b => Buffer.from(b).toString('hex'),
    hexToBytes: h => [...Buffer.from(String(h).replace(/[^0-9a-f]/gi, ''), 'hex')],
    toBytes: s => [...Buffer.from(String(s))],
    fromBytes: b => Buffer.from(b).toString('latin1'),
    print: emit, output: emit, log: emit,
    console: { log: emit, error: emit, warn: emit },
  };
  const context = vm.createContext(sandbox);
  let result;
  try {
    result = vm.runInContext(String(code), context, { timeout: Math.min(Math.max(parseInt(timeoutMs, 10) || 5000, 100), 10_000), displayErrors: true });
  } catch (err) {
    const partial = logs.join('\n');
    return { report: `خطأ أثناء تنفيذ السكربت: ${String(err?.message || err).slice(0, 300)}${partial ? `\nمخرجات قبل الخطأ:\n${partial.slice(0, 1000)}` : ''}`, evidence: partial };
  }
  let tail = '';
  if (result !== undefined) { try { tail = typeof result === 'string' ? result : JSON.stringify(result); } catch { tail = String(result); } }
  const out = [logs.join('\n'), tail].filter(Boolean).join('\n');
  const hit = findFlag(out, re);
  return { report: `مخرجات السكربت:\n${out.slice(0, OBS_TEXT_CAP) || '(لا مخرجات — تذكّر print(result))'}${hit ? `\n🏁 ${hit}` : ''}`, evidence: out };
}

/* ------------------------------------------------------------------ */
/* HTTP tool (web category)                                            */
/* ------------------------------------------------------------------ */

function safeHeaders(h) {
  const out = {};
  if (h && typeof h === 'object') {
    for (const [k, v] of Object.entries(h)) {
      if (!/^[\x21-\x7e]+$/.test(k)) continue;
      if (/^(host|content-length|connection|transfer-encoding)$/i.test(k)) continue;
      out[k] = String(v).slice(0, 2000);
    }
  }
  return out;
}

export async function httpRequest({ url, method = 'GET', headers, body, baseUrl } = {}) {
  let target;
  try { target = new URL(String(url), baseUrl || undefined); }
  catch { throw new Error(`رابط غير صالح: ${String(url).slice(0, 120)}`); }
  if (!/^https?:$/.test(target.protocol)) throw new Error('يُسمح فقط بـ http/https.');
  const m = String(method || 'GET').toUpperCase();
  if (!['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].includes(m)) throw new Error(`طريقة غير مدعومة: ${m}`);
  const init = { method: m, headers: safeHeaders(headers), redirect: 'manual', signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) };
  if (body != null && !['GET','HEAD'].includes(m)) init.body = typeof body === 'string' ? body : JSON.stringify(body);
  const res = await fetch(target, init);
  const buf = Buffer.from(await res.arrayBuffer());
  const bodyText = buf.subarray(0, HTTP_MAX_BODY).toString('utf8');
  const headerLines = [...res.headers.entries()].map(([k, v]) => `${k}: ${v}`).join('\n');
  const truncated = buf.length > HTTP_MAX_BODY ? `\n…(الجسم مقطوع عند ${HTTP_MAX_BODY} بايت من أصل ${buf.length})` : '';
  const report = `HTTP ${res.status} ${res.statusText} — ${m} ${target.href}\n` +
    `[الترويسات]\n${headerLines}\n[الجسم]\n${bodyText}${truncated}`;
  return { status: res.status, headers: headerLines, body: bodyText, report, evidence: `${headerLines}\n${bodyText}` };
}

// Deterministic web recon: fetch the target plus the paths CTFs most often hide a
// flag in (robots.txt, /flag, source comments, .git, backups, …) and search every
// response — including HTML comments and headers — for the flag. Model-free; only
// reports a flag it actually read from a response.
const WEB_PATHS = ['', '/robots.txt', '/flag', '/flag.txt', '/flag.php', '/flag.html', '/sitemap.xml',
  '/.git/config', '/.git/HEAD', '/.env', '/.htaccess', '/backup', '/backup.zip', '/admin', '/secret',
  '/api/flag', '/index.php~', '/config.php.bak', '/.well-known/security.txt', '/humans.txt'];
export async function webRecon({ target, flagFormat, baseUrl, paths, maxRequests = 40 } = {}) {
  const re = buildFlagRegex(flagFormat);
  const base = String(target || baseUrl || '').trim();
  if (!base) throw new Error('يلزم هدف (URL) للاستطلاع.');
  let origin; try { origin = new URL(base).origin; } catch { throw new Error('رابط غير صالح.'); }
  const seen = new Set(), queue = [], lines = []; let allEvidence = '', foundFlag = null;
  const enqueue = u => {
    try { const abs = new URL(u, base).href.split('#')[0];
      if (new URL(abs).origin === origin && !seen.has(abs) && seen.size < 120) { seen.add(abs); queue.push(abs); } } catch { /* skip */ }
  };
  enqueue(base);
  for (const p of (Array.isArray(paths) && paths.length ? paths : WEB_PATHS)) enqueue(new URL(p || '/', base).href);
  let budget = Math.min(Math.max(parseInt(maxRequests, 10) || 40, 1), 80);
  while (queue.length && budget-- > 0 && !foundFlag) {
    const u = queue.shift();
    let r;
    try { r = await httpRequest({ url: u, method: 'GET' }); }
    catch (err) { lines.push(`${u.replace(origin, '') || '/'} → خطأ: ${String(err?.message || err).slice(0, 40)}`); continue; }
    const rel = u.replace(origin, '') || '/';
    lines.push(`${rel} → HTTP ${r.status}`);
    const comments = [...r.body.matchAll(/<!--([\s\S]*?)-->/g)].map(c => c[1]).join('\n');
    const hay = `${r.headers}\n${r.body}\n${comments}`;
    allEvidence += `\n[${rel}]\n${hay.slice(0, 2500)}`;
    const hit = findFlag(hay, re);
    if (hit) { foundFlag = hit; lines.push(`  🏁 flag في ${rel}: ${hit}`); break; }
    // Smart discovery: follow same-origin links/scripts/forms + note form inputs.
    const ct = r.headers.toLowerCase();
    if (/html|xml|javascript|json|text/.test(ct) || r.body.includes('<')) {
      for (const m of r.body.matchAll(/(?:href|src|action|data-url|content)\s*=\s*["']([^"'<>\s]+)["']/gi)) enqueue(m[1]);
      for (const m of r.body.matchAll(/["'](\/[A-Za-z0-9_./-]{2,60}\.(?:js|json|txt|php|html|bak|xml))["']/g)) enqueue(m[1]);
      const forms = [...r.body.matchAll(/<form[^>]*action\s*=\s*["']([^"']+)["'][^>]*>/gi)].map(f => f[1]);
      const inputs = [...r.body.matchAll(/<input[^>]*name\s*=\s*["']([^"']+)["']/gi)].map(i => i[1]);
      if (forms.length || inputs.length) lines.push(`  نماذج: ${forms.slice(0, 3).join(', ')} | حقول: ${inputs.slice(0, 6).join(', ')}`);
    }
  }
  return {
    report: `استطلاع ويب (زحف) لـ ${base} — زار ${seen.size - queue.length} صفحة:\n${lines.slice(0, 50).join('\n')}${foundFlag ? `\n🏁 ${foundFlag}` : '\n(لا flag في الصفحات/المسارات — جرّب scan (sqlmap) أو http للاستغلال)'}`,
    evidence: `${foundFlag || ''}\n${allEvidence}`.slice(0, EVIDENCE_CAP), flag: foundFlag,
  };
}

/* ------------------------------------------------------------------ */
/* The agent loop                                                      */
/* ------------------------------------------------------------------ */

export const CTF_SYSTEM_PROMPT = [
  'أنت "Reasonix CTF Agent" — وكيل يحل تحديات CTF على أهداف مصرَّح بها فقط (مختبرات/مسابقات).',
  'تعمل بحلقة خطوة-بخطوة: في كل خطوة تُرجع كائن JSON واحداً فقط يصف الأداة التالية التي تريد تشغيلها، ثم تتلقى نتيجتها الحقيقية وتقرر الخطوة التالية.',
  'لا تكتب أي نص خارج JSON. لا تضع أسوار شيفرة (```), فقط JSON خام.',
  'مهم: البيانات الكاملة للتحدي (الملاحظات/الملف) متاحة للأدوات داخل الخادم حتى لو ظهرت لك مقصوصة. لذلك للبيانات الضخمة (مثل مصفوفة 624 عدداً لـ MT19937) **لا تحاول نسخها بنفسك** — استدعِ {"action":"solve","args":{}} وسيعمل على المدخل كاملاً.',
  'الأدوات المتاحة (action):',
  '• {"thought":"...","action":"multipart","args":{}} — للفلاج متعدّد المراحل (مثل CTF{A_B_C}) حيث كل جزء تحدٍّ منفصل موصوف في النص: يحل كل جزء بالتقنية المناسبة ويجمّعهم تلقائياً. (action "solve" يستدعيه تلقائياً عند اكتشاف صيغة متعددة الأجزاء.)',
  '• {"thought":"...","action":"solve","args":{}} — **ابدأ دائماً بهذه.** محرّك شامل يبصم المدخل ويجرّب كل الهجمات الحتمية المناسبة تلقائياً (RSA بكل هجماته، MT19937، فك متعدّد الطبقات، XOR، Vigenère/Affine، JWT، هاش، تحليل الملف) على البيانات الكاملة ويعيد الـflag إن وُجد. إن لم ينجح، انتقل لأداة محدّدة.',
  '• {"thought":"...","action":"http","args":{"url":"...","method":"GET","headers":{},"body":""}} — يرسل طلب HTTP حقيقي للهدف (SQLi/XSS/IDOR/LFI/auth…). استخدم عناوين نسبية أو كاملة.',
  '• {"thought":"...","action":"web_recon","args":{}} — استطلاع ويب تلقائي: يجلب الهدف والمسارات الشائعة (robots.txt، /flag، تعليقات المصدر، .git، نسخ احتياطية) ويبحث عن الفلاج فيها. ابدأ به لتحديات الويب قبل الاستغلال اليدوي.',
  '• {"thought":"...","action":"decode","args":{"scheme":"base64|base64url|base32|hex|url|rot13|rotn|rot47|atbash|binary|decimal|morse|reverse|xor|gzip|zlib|ascii85","data":"...","key":"(لـ xor/rotn)"}} — فك ترميز/تشفير حتمي.',
  '• {"thought":"...","action":"rsa","args":{"n":"...","e":"...","c":"...","d":"(اختياري إذا كان d معروفاً)"}} — يحل RSA النصّي: يحلّل n إلى عوامله (Trial/Fermat/Pollard-rho)، يحسب d، ويفك c إلى النص الأصلي. استخدمه فوراً متى رأيت قيم n و e و c. تقبل الأرقام بصيغة عشرية أو 0x… . يجرّب تلقائياً **هجوم Wiener** (ينفع حتى مع n بحجم 1024-bit إذا كان e كبيراً/قريباً من n أي d صغير) ثم تحليل العوامل. إن كان n ضخماً وغير قابل للكسر بهذه الطرق سيُبلغك بصدق أنه تعذّر.',
  '• {"thought":"...","action":"mt19937","args":{"outputs":"قائمة الأعداد أو نص يحوي 624+ عدداً","count":16,"ciphertextHex":"(اختياري)"}} — يكسر مولّد Mersenne Twister: يستعيد الحالة من 624 مخرَجاً متتالياً ويتنبّأ بالمخرجات التالية (وإن أعطيته ciphertextHex يفك XOR به). استخدمه فوراً متى رأيت قائمة طويلة (≥624) من أعداد 32-بت.',
  '• {"thought":"...","action":"auto_decode","args":{"data":"السلسلة المشفّرة"}} — فكّاك تلقائي متعدّد الطبقات: يجرّب كل تسلسلات الترميز (base64/base32/hex/url/rot/atbash/binary/decimal/morse/reverse/ascii85/gzip/zlib) حتى عمق 6 ويعيد السلسلة التي تُظهر الفلاج. **ابدأ به دائماً لأي تحدي ترميز/تشفير نصّي** قبل المحاولة اليدوية.',
  '• {"thought":"...","action":"xor","args":{"mode":"brute|repeating|known","dataHex":"...","data":"...","known":"(لـ known)","keySize":"(اختياري)"}} — أدوات XOR: brute لمفتاح بايت واحد، repeating لكسر مفتاح متكرّر آلياً (Hamming + تحليل أعمدة + crib-drag بصيغة الفلاج)، known لاشتقاق المفتاح من نص معلوم.',
  '• {"thought":"...","action":"vigenere","args":{"data":"...","key":"(اختياري؛ بدونه يكسره آلياً)"}} — شيفرة Vigenère: فكّ بمفتاح، أو كسر بلا مفتاح عبر IC + تحليل تردّد.',
  '• {"thought":"...","action":"affine","args":{"data":"..."}} — يكسر شيفرة Affine بتجربة كل المفاتيح الصالحة.',
  '• {"thought":"...","action":"substitution","args":{"data":"..."}} — يكسر شيفرة الاستبدال أحادية الأبجدية بالتحليل الإحصائي (hill-climbing).',
  '• {"thought":"...","action":"ecb","args":{"dataHex":"..."}} — يكشف نمط ECB (كتل 16 بايت مكرّرة).',
  '• {"thought":"...","action":"mtp","args":{"ciphertexts":["hex1","hex2",...]}} — many-time-pad: يستعيد النصوص عند إعادة استخدام نفس مفتاح التدفّق/الـnonce.',
  '• {"thought":"...","action":"dlog","args":{"g":"...","h":"...","p":"...","order":"(اختياري)"}} — يحل اللوغاريتم المنفصل g^x≡h mod p (Diffie-Hellman ضعيف) عبر BSGS.',
  '• {"thought":"...","action":"ecc","args":{"p":"...","a":"...","b":"...","Gx":"...","Gy":"...","Qx":"...","Qy":"...","order":"(اختياري)"}} — يحل ECDLP (k·G=Q) على منحنى بيضوي ضعيف عبر BSGS.',
  '• {"thought":"...","action":"padding_oracle","args":{"ciphertextHex":"IV+الكتل","url":"http://.../{ct}","method":"POST","body":"(قالب فيه {ct})","validWhen":"200 أو regex"}} — هجوم padding oracle على CBC: يفك النص بلا مفتاح باستخدام خدمة تكشف صحّة الـpadding. {ct} يُستبدل بالنص المزوّر.',
  '• {"thought":"...","action":"crt","args":{"remainders":[r1,r2,...],"moduli":[m1,m2,...]}} — نظرية البواقي الصينية: يحل x ≡ r_i (mod m_i).',
  '• {"thought":"...","action":"rabin","args":{"n":"...","c":"...","p":"(اختياري)","q":"(اختياري)"}} — فك تشفير Rabin (c=m² mod n): يعيد الجذور الأربعة ويختار المطابق للصيغة.',
  '• {"thought":"...","action":"length_ext","args":{"algo":"sha256|sha1|md5","origHex":"هاش secret‖message","origLen":العدد,"append":"&admin=1"}} — هجوم تمديد الطول: يزوّر H(secret‖message‖pad‖append) بلا معرفة السر.',
  '• {"thought":"...","action":"rsa","args":{...}} — بالإضافة للأساسي، يدعم: الجذر التكعيبي (e صغير)، المعامل المشترك (e2,c2)، العامل المشترك (n2)، وHåstad (n و c كمصفوفات/قوائم).',
  '• {"thought":"...","action":"jwt","args":{"token":"xxx.yyy.zzz","secrets":"(اختياري)"}} — يفك JWT، يقترح تزوير alg=none، ويخمّن سر HS256 الضعيف.',
  '• {"thought":"...","action":"hash","args":{"hash":"md5/sha1/sha256 hex","wordlist":"(اختياري)"}} — يحدّد نوع الهاش ويكسره بقاموس.',
  '• {"thought":"...","action":"creds","args":{"wordlist":"(اختياري)"}} — يستخرج اسم مستخدم/كلمة سر (حين يكون الجواب بيانات اعتماد لا فلاغ): Basic auth، روابط فيها user:pass، USER/PASS، حقول JSON، وأزواج user:hash يكسرها بإثبات. كل بيان موجود حرفياً أو مُثبت بإعادة التجزئة.',
  '• {"thought":"...","action":"script","args":{"code":"...JavaScript..."}} — **ينفّذ كود JavaScript تكتبه أنت** في بيئة معزولة (بدون شبكة/ملفات، مهلة 5 ثوانٍ) ويعيد مخرجاته. استخدمه لعكس أي دالة check()/encode() مخصّصة أو لأي رياضيات/تحويل بايتات خاص بالتحدي. **مهم جداً: اكتب JavaScript فقط — ليس Python.** عمليات البت: `<<`, `>>`, `& 0xff`. اطبع النتيجة بـ `print(result)` وإلا لن تظهر. متاح لك مساعدات جاهزة: `sha256(x)`, `sha1(x)`, `md5(x)`, `sha512(x)`, `hmac(algo,key,msg)` (كلها تُرجع مصفوفة بايتات)، و`bytesToHex`, `hexToBytes`, `toBytes`, `fromBytes`. مثال عكس: اقرأ TARGET وأي مفتاح (حتى لو من sha256(SEED))، اعكس العمليات بايتاً بايتاً، ثم `print(fromBytes(bytes))`.',
  '• {"thought":"...","action":"define_tool","args":{"name":"my_solver","code":"...JS يقرأ التحدي من المتغير data ويطبع الفلاج...","when":"regex لنوع التحدي"}} — **عرّف أداة جديدة بنفسك** لنوع ليس له أداة مدمجة. اكتب كوداً **عاماً** يقرأ من `data` (نص التحدي كاملاً) لا قيماً مثبّتة، فتُحفظ وتُجرَّب تلقائياً على كل تحدٍّ مشابه مستقبلاً بلا تدخّل. استخدمها متى حللت نوعاً جديداً بالسكربت لتجعله دائماً.',
  '• {"thought":"...","action":"use_tool","args":{"name":"my_solver"}} — شغّل أداة عرّفتها سابقاً على التحدي الحالي.',
  '• {"thought":"...","action":"analyze_file","args":{}} — يحلل الملف المرفوع (strings، magic bytes، ملفات مدمجة، بيانات ملحقة). استخدمه مرة إذا رُفع ملف.',
  '• {"thought":"...","action":"file_scan","args":{}} — يشغّل أدوات المنصة الحقيقية على الملف المرفوع (binwalk لاستخراج الملفات المدمجة/الـfirmware، volatility لتفريغات الذاكرة، استخراج السلاسل). استخدمه لتحديات forensics/stego/firmware.',
  '• {"thought":"...","action":"scan","args":{}} — يشغّل فاحص المنصة على الهدف (استطلاع + اكتشاف ثغرات) ويعيد ملخصاً. مفيد للبداية في تحديات الويب.',
  '• {"thought":"...","action":"search","args":{"pattern":"regex"}} — يبحث بتعبير نمطي داخل كل الأدلة المجمّعة حتى الآن.',
  '• {"thought":"...","action":"submit","args":{"flag":"الـflag"}} — أعلن الـflag النهائي. لن يُقبل إلا إذا طابق الصيغة المطلوبة وظهر فعلاً داخل الأدلة المجمّعة.',
  '• {"thought":"...","action":"give_up","args":{"reason":"..."}} — الملاذ الأخير فقط بعد تجربة كل الأدوات بما فيها "script". لا تستسلم ما دامت هناك أداة لم تُجرَّب.',
  'مبدأ أساسي: لا توجد حالة "لا أداة لها" — لأي تحدٍّ غير قياسي استخدم "script" واكتب كوداً يحلّه (عكس دالة، رياضيات، تحويل بايتات). جرّب أدوات مختلفة بالتتابع ولا تكرّر نفس الخطوة الفاشلة. لكن لا تُعلن flag إلا إذا طابق الصيغة وظهر في دليل حقيقي — الصدق فوق كل شيء.',
  'قواعد صارمة: لا تختلق flag أبداً؛ يجب أن يأتي من أدلة حقيقية جمعتها الأدوات. إذا فشلت أداة، اقرأ الخطأ وجرّب مدخلاً مختلفاً. فكّر بمنهجية: استطلع، كوّن فرضية، اختبرها بأداة، لاحظ، كرّر.',
  'للتشفير: جرّب عدة مخططات بالتسلسل (base64 ثم hex ثم rot13…). للويب: جرّب حقن المعاملات، تجاوز المصادقة، IDOR، LFI، كشف المسارات. للملفات: حلّل أولاً ثم فك أي بيانات مدمجة.',
  'للـReversing/التشفير المخصّص (دالة check()/encode() معطاة، أو عمليات بت/ضرب/XOR مخصّصة): لا تحسب يدوياً في رأسك — اكتب كود JavaScript يعكس العملية واستدعِ action "script". هذا أقوى أدواتك للتحديات غير القياسية.',
  'الطبقات المتعددة: كثير من تحديات التشفير مغلّفة بأكثر من طبقة. إذا أعطتك أداة decode نصاً مقروءاً لكنه ليس الـflag النهائي، لا تستسلم — مرّر هذا الناتج نفسه إلى decode مرة أخرى بمخطط آخر.',
  'تلميح مهم جداً: إذا كان الناتج المفكوك على شكل «بادئة{...}» (فيه أقواس {} مثل صيغة الـflag) لكن البادئة لا تطابق الصيغة المطلوبة، فالبادئة غالباً مُزاحة بشيفرة تبديل كلاسيكية. طبّق على هذا الناتج: rot13 أولاً، ثم جرّب rotn بكل قيم key من 1 إلى 25، ثم atbash — واحدة منها ستصحّح البادئة. مثال: «PGS{...}» هي «CTF{...}» بعد ROT13، و«synt{...}» هي «flag{...}» بعد ROT13.',
].join('\n');

function buildTurnText({ target, flagFormat, notes, hasFile, scanSummary }) {
  const parts = [
    `【تحدٍّ CTF على هدف مصرَّح به】`,
    target ? `الهدف: ${target}` : 'الهدف: (لا يوجد URL — التحدي قائم على ملف/نص)',
    `صيغة الـflag المطلوبة: ${flagFormat || '(افتراضي) flag{...} / CTF{...}'}`,
    hasFile ? 'مرفق: ملف تم رفعه — استخدم analyze_file لفحصه.' : '',
    notes ? `ملاحظات/معطيات التحدي:\n${String(notes).slice(0, 4000)}` : '',
    scanSummary ? `ملخص فحص سابق متاح:\n${String(scanSummary).slice(0, 3000)}` : '',
    'ابدأ الآن. أعِد خطوتك الأولى ككائن JSON واحد فقط.',
  ].filter(Boolean);
  return parts.join('\n');
}

// Pull the first well-formed JSON object out of a model reply.
export function parseAction(text) {
  if (typeof text !== 'string') return null;
  let s = text.trim().replace(/^```(?:json)?/i, '').replace(/```$/,'').trim();
  const start = s.indexOf('{');
  if (start === -1) return null;
  // Walk braces honoring strings/escapes so we stop at the matching close.
  let depth = 0, inStr = false, esc = false;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (esc) { esc = false; continue; }
    if (c === '\\') { esc = true; continue; }
    if (c === '"') inStr = !inStr;
    else if (!inStr && c === '{') depth++;
    else if (!inStr && c === '}') { depth--; if (depth === 0) {
      try { return JSON.parse(s.slice(start, i + 1)); } catch { return null; }
    } }
  }
  return null;
}

/* Runs one tool and returns { observation, evidence }. Pure dispatch; all guards
   live in the individual tools. `ctx` carries target/file/scan hooks. */
async function runTool(action, args, ctx) {
  switch (action) {
    case 'http': {
      const r = await httpRequest({ ...args, baseUrl: ctx.target || undefined });
      return { observation: r.report, evidence: r.evidence };
    }
    case 'decode': {
      const out = decode(args?.scheme, args?.data, args?.key);
      return { observation: `فك (${args?.scheme}) →\n${out.slice(0, OBS_TEXT_CAP)}`, evidence: out };
    }
    case 'rsa': {
      const r = rsaSolve(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'mt19937': case 'mt': {
      const r = mt19937Solve(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'auto_decode': case 'autodecode': {
      const r = autoDecode({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'multipart': {
      const r = multipartSolve({ data: args?.data ?? ctx.autoText, flagFormat: ctx.flagFormatRaw || args?.flagFormat });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'solve': case 'auto': {
      // The model often tries to hand `solve` a reversing script — honour that.
      if (args?.code) { const r = runScript({ ...args, data: args.data ?? ctx.autoText, flagFormat: ctx.flagRegex?.source }); return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence }; }
      const r = autoSolve({ data: args?.data ?? ctx.autoText ?? '', file: ctx.file, flagFormat: ctx.flagRegex?.source });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'script': case 'run': case 'exec': case 'js': {
      const r = runScript({ ...args, data: args?.data ?? ctx.autoText, flagFormat: ctx.flagRegex?.source });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'define_tool': {
      // The agent authors a REUSABLE solver (reads `data`, prints the flag). It is
      // test-run immediately on this challenge, saved on success, and auto-tried on
      // matching future challenges — the agent extending itself, no code edits.
      const nm = defineLearnedTool(args?.name, args?.code, args?.when);
      const r = runScript({ code: args.code, data: args?.data ?? ctx.autoText, flagFormat: ctx.flagRegex?.source });
      return { observation: `عرّفتُ أداة متعلّمة "${nm}" (تُجرَّب تلقائياً مستقبلاً على ما يطابق "${args?.when || '*'}").\nتشغيل تجريبي:\n${r.report.slice(0, OBS_TEXT_CAP)}`, evidence: r.evidence };
    }
    case 'use_tool': {
      const lt = listLearnedTools().find(t => t.name === String(args?.name || ''));
      if (!lt) return { observation: `لا توجد أداة متعلّمة باسم "${args?.name}". المتاح: ${listLearnedTools().map(t => t.name).join(', ') || '(لا شيء)'}`, evidence: '' };
      const r = runScript({ code: lt.code, data: args?.data ?? ctx.autoText, flagFormat: ctx.flagRegex?.source });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'xor': {
      const a = { flagFormat: ctx.flagRegex?.source, ...args };
      const mode = String(args?.mode || '').toLowerCase();
      const r = mode === 'repeating' ? xorRepeating(a)
        : mode === 'known' ? xorKnownPlain(a)
        : xorBrute(a);
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'vigenere': {
      const r = vigenere({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'affine': {
      const r = affine({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'substitution': case 'subst': {
      const r = substitution({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'ecb': {
      const r = ecbDetect(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'mtp': case 'many_time_pad': {
      const r = manyTimePad({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'dlog': case 'discrete_log': {
      const r = discreteLog(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'ecc': case 'ecdlp': {
      const r = eccSolve(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'crt': {
      const r = crtSolve(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'rabin': {
      const r = rabinSolve({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'length_ext': case 'hash_ext': {
      const r = lengthExtend(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'padding_oracle': case 'padding': {
      const { ciphertextHex, blockSize = 16, url, method = 'POST', body: bodyTemplate, headers, validWhen } = args || {};
      if (!url || !ciphertextHex) return { observation: 'padding_oracle يتطلب url و ciphertextHex (و validWhen لكشف صحّة الـpadding).', evidence: '' };
      const oracle = async ctHex => {
        const target = String(url).replace(/\{ct\}/g, ctHex);
        const sentBody = bodyTemplate ? String(bodyTemplate).replace(/\{ct\}/g, ctHex) : undefined;
        const r = await httpRequest({ url: target, method, headers, body: sentBody, baseUrl: ctx.target || undefined });
        if (validWhen == null) return r.status >= 200 && r.status < 300;        // default: 2xx = valid pad
        if (/^\d{3}$/.test(String(validWhen))) return r.status === Number(validWhen);
        try { return new RegExp(String(validWhen)).test(r.report); } catch { return r.report.includes(String(validWhen)); }
      };
      const r = await paddingOracleDecrypt({ ciphertextHex, blockSize, oracle });
      const s = r.plaintext.toString('latin1');
      return { observation: `فك padding-oracle:\n${s.slice(0, OBS_TEXT_CAP)}`, evidence: `${s}\n${r.plaintext.toString('hex')}` };
    }
    case 'jwt': {
      const r = jwtTool(args || {});
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'hash': case 'hash_crack': {
      const r = hashCrack({ flagFormat: ctx.flagRegex?.source, ...args });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'creds': case 'credentials': case 'credential': {
      const r = extractCredentials({ data: args?.data ?? ctx.autoText ?? '', file: ctx.file, wordlist: args?.wordlist });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'analyze_file': {
      if (!ctx.file) return { observation: 'لا يوجد ملف مرفوع لهذا التحدي.', evidence: '' };
      const r = analyzeFile(ctx.file, ctx.flagRegex, ctx.filename);
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'file_scan': {
      // Runs the platform's real forensics tools (binwalk, volatility, string
      // extraction, embedded-file carving) on the uploaded file.
      if (!ctx.fileScan) return { observation: 'أدوات فحص الملفات غير متاحة في هذه البيئة.', evidence: '' };
      const summary = await ctx.fileScan();
      return { observation: String(summary).slice(0, OBS_TEXT_CAP), evidence: String(summary) };
    }
    case 'scan': {
      if (!ctx.scan) return { observation: 'الفحص غير متاح في هذه البيئة.', evidence: '' };
      const summary = await ctx.scan(ctx.target);
      return { observation: String(summary).slice(0, OBS_TEXT_CAP), evidence: String(summary) };
    }
    case 'web_recon': case 'webrecon': {
      const tgt = args?.target || ctx.target;
      if (!tgt) return { observation: 'لا يوجد هدف (URL) للاستطلاع.', evidence: '' };
      const r = await webRecon({ target: tgt, flagFormat: ctx.flagRegex?.source, paths: args?.paths });
      return { observation: r.report.slice(0, OBS_TEXT_CAP), evidence: r.evidence };
    }
    case 'search': {
      let re; try { re = new RegExp(String(args?.pattern || '').slice(0, 300), 'gi'); }
      catch { return { observation: 'نمط regex غير صالح.', evidence: '' }; }
      const hits = [...ctx.evidence().matchAll(re)].slice(0, 40).map(m => m[0]);
      re.lastIndex = 0;
      return { observation: hits.length ? `مطابقات (${hits.length}):\n${hits.join('\n')}` : 'لا مطابقات في الأدلة.', evidence: '' };
    }
    default:
      return { observation: `أداة غير معروفة: ${action}`, evidence: '' };
  }
}

/*
 * Solve one CTF challenge.
 *   opts.callModel(messages) -> Promise<{ ok, text, error }>  (provider-neutral)
 *   opts.target, opts.flagFormat, opts.notes, opts.file (Buffer|null), opts.filename
 *   opts.scan(target) -> Promise<string>   (optional)
 *   opts.maxSteps, opts.onStep(stepObj)     (optional)
 * Returns { solved, flag, steps:[...], reason }.
 */
export async function solveCtf(opts = {}) {
  const flagRegex = buildFlagRegex(opts.flagFormat);
  const rawSteps = parseInt(opts.maxSteps, 10);
  // Unlimited: run until a flag, a give-up, stagnation, or the wall-clock deadline.
  const unlimited = opts.unlimited === true || rawSteps === 0;
  const maxSteps = unlimited ? CTF_MAX_STEPS_HARD : Math.min(Math.max(rawSteps || CTF_MAX_STEPS_DEFAULT, 1), CTF_MAX_STEPS_CAP);
  const deadline = unlimited ? Date.now() + (parseInt(opts.maxMs, 10) || CTF_UNLIMITED_MS) : Infinity;
  const file = Buffer.isBuffer(opts.file) ? opts.file : (opts.file ? Buffer.from(opts.file) : null);
  let evidencePool = '';
  // Full, untruncated challenge text for deterministic tools (the model only ever
  // sees a bounded slice, so big inputs like a 624-int MT19937 leak must reach the
  // tools this way, not by the model relaying them).
  const autoText = [opts.notes || '', opts.target || ''].filter(Boolean).join('\n');
  const ctx = {
    target: opts.target || '', file, filename: opts.filename || 'upload', flagRegex, flagFormatRaw: opts.flagFormat || '',
    autoText,
    scan: typeof opts.scan === 'function' ? opts.scan : null,
    fileScan: typeof opts.fileScan === 'function' ? opts.fileScan : null,
    evidence: () => evidencePool,
  };
  const addEvidence = chunk => {
    if (!chunk) return;
    evidencePool = (evidencePool + '\n' + String(chunk)).slice(-EVIDENCE_CAP);
  };
  const steps = [];
  const emit = step => { steps.push(step); if (typeof opts.onStep === 'function') { try { opts.onStep(step); } catch { /* ignore */ } } };
  const solKey = solutionKey(autoText, opts.flagFormat);
  let lastScriptCode = '';                 // last script the model ran (for the solution cache)
  const rememberAndReturn = (flag, reason, code) => { recordSolution(solKey, { flag, method: reason, code: code || '' }); return { solved: true, flag, steps, reason }; };

  // Step -1: if this EXACT challenge was solved before via a script, replay that code
  // deterministically (then verify) — kills the "solved once, failed on retry" flakiness.
  const cached = recallSolution(solKey);
  if (cached && cached.code) {
    try {
      const r = runScript({ code: cached.code, data: autoText, flagFormat: opts.flagFormat });
      const hit = findFlag(r.evidence || '', flagRegex);
      if (hit) { addEvidence(r.evidence); emit({ type: 'flag', thought: 'إعادة تشغيل حلٍّ محفوظ (حتمي)', message: hit }); return { solved: true, flag: hit, steps, reason: 'cached-replay' }; }
    } catch { /* fall through to a fresh solve */ }
  }

  // Step 0a: if a file was uploaded, run the platform's real forensics tools
  // (binwalk / volatility / string extraction / carving) up front — their output
  // becomes evidence, so a flag hiding in extracted data is caught immediately.
  let fileScanText = '';
  if (file && ctx.fileScan) {
    try {
      fileScanText = String(await ctx.fileScan());
      addEvidence(fileScanText);
      emit({ type: 'action', action: 'file_scan', thought: 'فحص الملف بأدوات المنصة (binwalk/volatility/strings)', observation: fileScanText.slice(0, OBS_TEXT_CAP) });
      const fhit = findFlag(fileScanText, flagRegex);
      if (fhit) { emit({ type: 'flag', thought: 'عُثر على flag في مخرجات أدوات الملف', message: fhit }); return rememberAndReturn(fhit, 'file_scan'); }
    } catch { /* ignore */ }
  }

  // Step 0b: for a web target, hunt the common flag locations (robots.txt, /flag,
  // source comments, .git, …) up front — model-free, only reports a real response flag.
  if (/^https?:\/\//i.test(String(opts.target || '').trim())) {
    try {
      const wr = await webRecon({ target: opts.target, flagFormat: opts.flagFormat });
      addEvidence(wr.evidence);
      emit({ type: 'action', action: 'web_recon', thought: 'استطلاع ويب للمسارات الشائعة', observation: String(wr.report).slice(0, OBS_TEXT_CAP) });
      if (wr.flag && findFlag(wr.flag, flagRegex)) { emit({ type: 'flag', thought: 'عُثر على flag عبر استطلاع الويب', message: wr.flag }); return rememberAndReturn(wr.flag, 'web_recon'); }
    } catch { /* ignore */ }
  }

  // Step 0: throw the whole deterministic arsenal at the full input before spending
  // any model turns. Solves most crypto/encoding/forensics challenges outright, and
  // sidesteps the model's input-size limit entirely.
  if (autoText || file) {
    try {
      const auto = autoSolve({ data: (autoText + '\n' + fileScanText).trim(), file, flagFormat: opts.flagFormat });
      addEvidence(auto.evidence);
      emit({ type: 'action', action: 'solve', thought: 'فحص تلقائي شامل للمدخل', observation: String(auto.report).slice(0, OBS_TEXT_CAP) });
      if (auto.solved && auto.flag && findFlag(auto.flag, flagRegex)) {
        emit({ type: 'flag', thought: `حُلّ تلقائياً عبر ${auto.method}`, message: auto.flag });
        return rememberAndReturn(auto.flag, 'auto-solved');
      }
    } catch (err) {
      emit({ type: 'thought', message: `autoSolve تعذّر: ${String(err?.message || err).slice(0, 120)}` });
    }
  }

  const messages = [{ role: 'user', content: buildTurnText({
    target: opts.target, flagFormat: opts.flagFormat, notes: opts.notes,
    hasFile: Boolean(file), scanSummary: opts.scanSummary,
  }) }];

  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const sigCounts = new Map();            // repeated-action detector
  // Every approach the agent can take. On a stall we steer it to an UNTRIED one
  // (and to `script`, the universal tool for any novel case) instead of giving up —
  // so it keeps finding solutions on its own without new tools being hand-added.
  const ALL_APPROACHES = ['solve', 'multipart', 'auto_decode', 'rsa', 'mt19937', 'xor', 'vigenere', 'affine', 'substitution',
    'ecb', 'mtp', 'dlog', 'ecc', 'rabin', 'crt', 'jwt', 'hash', 'creds', 'length_ext', 'padding_oracle', 'http', 'web_recon', 'scan', 'file_scan', 'analyze_file', 'search', 'script', 'define_tool'];
  const triedTools = new Set();
  const untried = () => ALL_APPROACHES.filter(t => !triedTools.has(t));
  let lastEvidenceLen = evidencePool.length, noProgress = 0;
  for (let i = 0; i < maxSteps; i++) {
    if (Date.now() > deadline) {
      emit({ type: 'exhausted', message: `انتهت المهلة الزمنية (${Math.round((opts.maxMs || CTF_UNLIMITED_MS) / 60000)} دقيقة) دون flag مؤكد.` });
      return { solved: false, flag: null, steps, reason: 'deadline' };
    }
    const safeCall = async () => { try { return await opts.callModel(messages); } catch (err) { return { ok: false, error: String(err?.message || err) }; } };
    let reply = await safeCall();
    // Transient-error resilience: a trial/free key (Cohere 20 req/min) returns 429,
    // and a slow provider can time out / drop the socket. Back off and retry a few
    // times instead of killing the whole job.
    const transient = e => /rate|limit|429|too many|trial|timeout|abort|aborted|fetch failed|network|ECONNRESET|ETIMEDOUT|EAI_AGAIN|503|502/i.test(String(e || ''));
    for (let attempt = 0; (!reply || !reply.ok) && transient(reply?.error) && attempt < 4; attempt++) {
      const wait = [6000, 12000, 20000, 30000][attempt];
      emit({ type: 'thought', message: `تعذّر المزود مؤقتاً (${String(reply?.error || '').slice(0, 60)}) — انتظار ${Math.round(wait / 1000)}ث ثم إعادة المحاولة…` });
      await sleep(wait);
      reply = await safeCall();
    }
    if (!reply || !reply.ok) {
      emit({ type: 'error', message: `تعذّر رد المزود: ${reply?.error || 'غير معروف'}` });
      return { solved: false, flag: null, steps, reason: 'provider-error' };
    }
    const action = parseAction(reply.text);
    if (!action || !action.action) {
      // Nudge the model back to strict JSON, once per malformed reply.
      emit({ type: 'thought', message: '(رد غير منسّق — إعادة توجيه للنموذج)', raw: String(reply.text).slice(0, 400) });
      messages.push({ role: 'assistant', content: String(reply.text).slice(0, 2000) });
      messages.push({ role: 'user', content: 'ردك لم يكن JSON صالحاً. أعِد خطوتك ككائن JSON واحد فقط بالشكل {"thought":"...","action":"...","args":{...}} دون أي نص آخر.' });
      continue;
    }

    const { action: name, args = {}, thought = '' } = action;

    if (name === 'submit') {
      const claimed = String(args.flag || '').trim();
      // Must match the format as a PRINTABLE flag (findFlag enforces that) AND appear
      // verbatim in real collected evidence. No test()-only shortcut.
      const matchesFormat = Boolean(findFlag(claimed, flagRegex));
      flagRegex.lastIndex = 0;
      const inEvidence = claimed && evidencePool.includes(claimed);
      if (matchesFormat && inEvidence) {
        emit({ type: 'flag', thought, message: claimed });
        return rememberAndReturn(claimed, 'verified', lastScriptCode);
      }
      // Honesty gate: reject an unverified flag and push the agent to keep working.
      const why = !claimed ? 'لم تُرسل أي قيمة.'
        : !matchesFormat ? 'لا يطابق صيغة الـflag المطلوبة.'
        : 'لم يظهر داخل أي دليل حقيقي جمعته الأدوات (قد يكون مُختلقاً).';
      emit({ type: 'rejected', thought, message: `رُفض "${claimed.slice(0, 120)}" — ${why}` });
      messages.push({ role: 'assistant', content: JSON.stringify(action).slice(0, 1500) });
      messages.push({ role: 'user', content: `رُفض الـflag: ${why} لا تخترع flag. تابع باستخدام الأدوات للعثور على الـflag الحقيقي من بيانات فعلية.` });
      continue;
    }

    if (name === 'give_up') {
      // Don't accept surrender while untried approaches remain — steer to one (esp.
      // `script`, which can solve any novel case). Only give up once truly exhausted.
      const left = untried();
      if (left.length) {
        emit({ type: 'thought', thought, message: `رفض الاستسلام — بقيت أدوات لم تُجرَّب: ${left.slice(0, 8).join(', ')}` });
        messages.push({ role: 'assistant', content: JSON.stringify(action).slice(0, 800) });
        messages.push({ role: 'user', content: `لا تستسلم. لم تجرّب بعد: ${left.join(', ')}. إن كانت الحالة غير قياسية، استخدم action "script" واكتب كوداً مخصّصاً يحلّها (لديك sha256/md5/hmac ومحوّلات البايتات). اختر أداة لم تُجرَّب وأعِد خطوة JSON واحدة.` });
        continue;
      }
      emit({ type: 'give_up', thought, message: String(args.reason || '').slice(0, 500) });
      return { solved: false, flag: null, steps, reason: 'agent-gave-up' };
    }

    // Execute a real tool.
    triedTools.add(name);
    if (args && typeof args.code === 'string' && args.code.trim()) lastScriptCode = args.code;  // remember model's script for the cache
    let result;
    try { result = await runTool(name, args, ctx); }
    catch (err) { result = { observation: `خطأ في الأداة (${name}): ${String(err?.message || err).slice(0, 300)}`, evidence: '' }; }
    addEvidence(result.evidence);

    emit({ type: 'action', action: name, args, thought, observation: result.observation });

    // Auto-detect a flag that appeared in real evidence even before the model submits.
    const auto = findFlag(result.evidence || '', flagRegex) || findFlag(result.observation || '', flagRegex);
    if (auto && evidencePool.includes(auto)) {
      emit({ type: 'flag', thought: 'عُثر على flag داخل نتيجة الأداة', message: auto });
      return rememberAndReturn(auto, 'auto-detected', lastScriptCode);
    }

    // Stagnation guards (mainly for unlimited mode): stop if the model keeps repeating
    // the exact same action, or runs many steps adding no new evidence — looping
    // forever would only burn a rate-limited key without getting closer to a flag.
    const sig = `${name}:${JSON.stringify(args).slice(0, 300)}`;
    sigCounts.set(sig, (sigCounts.get(sig) || 0) + 1);
    if (evidencePool.length > lastEvidenceLen) { lastEvidenceLen = evidencePool.length; noProgress = 0; } else noProgress++;
    const repeats = sigCounts.get(sig);
    const stalled = repeats >= 3 || (unlimited && noProgress >= 12);
    // Only truly stop when EVERY approach has been tried and still no progress — and
    // even then it's an honest "couldn't solve", never a fabricated flag.
    if (stalled && untried().length === 0) {
      emit({ type: 'exhausted', message: `توقّف بصدق: جُرِّبت كل الأدوات دون العثور على flag مؤكد. (قد يحتاج مفتاح نموذج أقوى لحالات reversing المعقّدة).` });
      return { solved: false, flag: null, steps, reason: 'exhausted-all-tools' };
    }

    messages.push({ role: 'assistant', content: JSON.stringify(action).slice(0, 1500) });
    // On a stall, steer to an UNTRIED approach instead of stopping; otherwise relay the result.
    let followUp;
    if (stalled) {
      const left = untried();
      followUp = `الخطوة (${name}) تكرّرت/لم تتقدّم. **لا تُعد نفس المدخل.** نتيجتك الأخيرة:\n${String(result.observation).slice(0, 1200)}\n\nجرّب أداة لم تُستخدَم بعد: ${left.join(', ')}. للحالات غير القياسية استخدم action "script" بكود مخصّص (متاح sha256/md5/hmac ومحوّلات بايتات). أعِد خطوة JSON واحدة بأداة جديدة.`;
    } else if (repeats >= 2) {
      followUp = `كرّرت (${name}) ${repeats} مرّات بلا نتيجة. غيّر المنهج — نتيجتك السابقة:\n${String(result.observation).slice(0, 1200)}\n\nصحّح الكود أو جرّب أداة مختلفة. أعِد خطوة JSON واحدة.`;
    } else {
      followUp = `نتيجة الأداة (${name}):\n${String(result.observation).slice(0, OBS_TEXT_CAP)}\n\nأعِد خطوتك التالية ككائن JSON واحد فقط.`;
    }
    messages.push({ role: 'user', content: followUp });
  }

  emit({ type: 'exhausted', message: unlimited ? `بلغ الحدّ الأقصى الصلب (${maxSteps} خطوة) دون flag مؤكد.` : `انتهت الخطوات (${maxSteps}) دون flag مؤكد.` });
  return { solved: false, flag: null, steps, reason: 'max-steps' };
}

/* ------------------------------------------------------------------ */
/* Self-test (no API key needed): node ctf-agent.mjs --selftest        */
/* ------------------------------------------------------------------ */
if (process.argv[1] && /ctf-agent\.mjs$/.test(process.argv[1]) && process.argv.includes('--selftest')) {
  let pass = 0, fail = 0;
  const eq = (name, got, want) => { const ok = got === want; console.log(`${ok ? '✓' : '✗'} ${name}`); if (ok) pass++; else { fail++; console.log(`   got:  ${JSON.stringify(got)}\n   want: ${JSON.stringify(want)}`); } };
  const truthy = (name, got) => { const ok = Boolean(got); console.log(`${ok ? '✓' : '✗'} ${name}`); if (ok) pass++; else { fail++; console.log(`   got: ${JSON.stringify(got)}`); } };

  eq('base64', decode('base64', 'ZmxhZ3t0ZXN0fQ=='), 'flag{test}');
  eq('base64url', decode('base64url', 'ZmxhZ3t0ZXN0fQ'), 'flag{test}');
  eq('hex', decode('hex', '666c61677b6865787d'), 'flag{hex}');
  eq('rot13', decode('rot13', 'synt{ebg}'), 'flag{rot}');
  eq('rotn', decode('rotn', ' pdkp', '2'), ' rfmr');
  eq('atbash', decode('atbash', 'uozt'), 'flag');
  eq('binary', decode('binary', '01100110 01101100 01100001 01100111'), 'flag');
  eq('decimal', decode('decimal', '102 108 97 103'), 'flag');
  eq('reverse', decode('reverse', '}galf{'), '{flag}');
  eq('url', decode('url', 'flag%7Bweb%7D'), 'flag{web}');
  eq('morse', decode('morse', '.-.. ---'), 'LO');
  eq('base32', decode('base32', 'MZXW6==='), 'foo');
  eq('xor (utf8 key)', decode('xor', Buffer.from('flag', 'utf8').map(b => b ^ 0x4b).toString('latin1'), 'K'), 'flag');
  eq('xor (hex key)', decode('xor', Buffer.from('flag', 'utf8').map(b => b ^ 0xab).toString('latin1'), 'abab'), 'flag');
  eq('rot47', decode('rot47', decode('rot47', 'flag{x}')), 'flag{x}');

  // RSA: factor n, recover d, decrypt c. Textbook n=3233 (61·53), e=17 → "A".
  truthy('rsa small (n=3233) → "A"', rsaSolve({ n: '3233', e: '17', c: '2790' }).evidence.startsWith('A'));
  // Fermat-friendly close primes p=10007, q=10009 → n=100160063, encrypt "Hi".
  (() => {
    const p = 10007n, q = 10009n, n = p * q, e = 65537n, phi = (p - 1n) * (q - 1n);
    const m = BigInt('0x' + Buffer.from('Hi').toString('hex'));           // "Hi"
    const c = (function mp(b, x, mod){b%=mod;let r=1n;while(x>0n){if(x&1n)r=r*b%mod;b=b*b%mod;x>>=1n;}return r;})(m, e, n);
    truthy('rsa fermat close primes → "Hi"', rsaSolve({ n: n.toString(), e: '65537', c: c.toString() }).evidence.startsWith('Hi'));
  })();
  truthy('rsa with given d', rsaSolve({ n: '3233', e: '17', c: '2790', d: '413' }).evidence.startsWith('A'));
  // Wiener's attack on a real 1024-bit challenge (small d, large e) → CTF{wiener_8431}.
  truthy('rsa Wiener (large e, small d)', rsaSolve({
    n: '133395763244759662261392768201240092670644227036665485300551022569008675494324433808461748479905596902002060153130578368188580303905617466158045931119689675042058858204290858805958270124221575702006416336422018285890723469050152828120871674103845164228002828237824451678193951186953222073682281718742314287013',
    e: '102006674242376299951067184277911287479178840815818110305321802775890371025371734672673533022323117242833935595063468578059708345885557703312126415584908028703592462819114233532875108028940918701347633143809323693121700263429218911760936919786311424184885851278556971174371743532945214938213371089977606016375',
    c: '74954190970887512762961441292376420449261207268757271513922590161858569936764473177232729337879269532665412659421839463738569128225873420557845052470540670931096837603775144292555615258764353953252852927269521074562998671507087337054385116422562969915004627024801497742595293564004414059836864406755766380795',
  }).evidence.includes('CTF{wiener_8431}'));
  // MT19937: generate a real stream, then prove we predict the continuation exactly.
  (() => {
    const U=x=>x>>>0; const mt=new Array(624); mt[0]=U(0x1234abcd);
    for(let i=1;i<624;i++) mt[i]=U((1812433253*(mt[i-1]^(mt[i-1]>>>30))+i));
    let idx=624; const g=()=>{if(idx>=624){for(let k=0;k<624;k++){const y=U((mt[k]&0x80000000)|(mt[(k+1)%624]&0x7fffffff));mt[k]=U(mt[(k+397)%624]^(y>>>1));if(y&1)mt[k]=U(mt[k]^0x9908b0df);}idx=0;}let y=mt[idx++];y^=y>>>11;y^=(y<<7)&0x9d2c5680;y^=(y<<15)&0xefc60000;y^=y>>>18;return U(y);};
    const seen=[];for(let i=0;i<624;i++)seen.push(g());
    const truth=[];for(let i=0;i<8;i++)truth.push(g());
    const r=mt19937Solve({ outputs: seen, count: 8 });
    const pred=r.evidence.split('\n')[0].split(',').slice(0,8).map(Number);
    truthy('mt19937 predicts next 8 exactly', truth.every((v,i)=>v===pred[i]));
  })();

  // Auto multi-layer decoder: base64(base64(rot13(flag))) → peel automatically.
  (() => {
    const rot13=t=>t.replace(/[A-Za-z]/g,c=>String.fromCharCode((c<='Z'?65:97)+(c.charCodeAt(0)-(c<='Z'?65:97)+13)%26));
    const inner=Buffer.from(rot13('CTF{auto_layers}')).toString('base64');
    const outer=Buffer.from(inner).toString('base64');
    truthy('auto_decode peels 2×base64+rot13', autoDecode({ data: outer, flagFormat: 'CTF{...}' }).evidence.includes('CTF{auto_layers}'));
  })();
  // Single-byte XOR brute.
  (() => {
    const key=0x42; const pt='CTF{xor_byte}'; const ct=Buffer.from([...pt].map(c=>c.charCodeAt(0)^key));
    truthy('xorBrute single byte', xorBrute({ dataHex: ct.toString('hex'), flagFormat: 'CTF{...}' }).evidence.includes('CTF{xor_byte}'));
  })();
  // Repeating-key XOR (crib-drag via flag prefix).
  (() => {
    const key=Buffer.from('KEY'); const pt=Buffer.from('CTF{repeating_xor_is_weak_1234}');
    const ct=Buffer.alloc(pt.length); for(let i=0;i<pt.length;i++)ct[i]=pt[i]^key[i%key.length];
    truthy('xorRepeating breaks repeating key', xorRepeating({ dataHex: ct.toString('hex'), flagFormat: 'CTF{...}' }).evidence.includes('CTF{repeating_xor_is_weak_1234}'));
  })();
  // Vigenère decrypt with key.
  truthy('vigenere decrypt', vigenere({ data: vigenere({ data:'CTF', key:'KEY', mode:'encrypt' }).evidence.split('\n')[1], key:'KEY', mode:'decrypt' }).evidence.includes('CTF'));
  // Affine brute (flagFormat as a regex so the plaintext is detected as the "flag").
  (() => {
    const enc=s=>s.replace(/[A-Z]/g,c=>String.fromCharCode((5*(c.charCodeAt(0)-65)+8)%26+65));
    truthy('affine brute', affine({ data: enc('FLAGISAFFINE'), flagFormat: 'FLAG[A-Z]+' }).evidence.includes('FLAGISAFFINE'));
  })();
  // RSA cube-root (e=3, tiny message).
  (() => {
    const m=BigInt('0x'+Buffer.from('Hi').toString('hex')); const c=m**3n;
    const n=(c+12345n); // n > c so no reduction (textbook small-e)
    truthy('rsa cube-root e=3', rsaSolve({ n:n.toString(), e:'3', c:c.toString() }).evidence.startsWith('Hi'));
  })();
  // RSA common modulus.
  (() => {
    const p=1000000007n,q=1000000009n,n=p*q; const e1=17n,e2=65537n;
    const m=12345678n; const c1=modpowT(m,e1,n),c2=modpowT(m,e2,n);
    function modpowT(b,x,md){b%=md;let r=1n;while(x>0n){if(x&1n)r=r*b%md;b=b*b%md;x>>=1n;}return r;}
    const r=rsaSolve({ n:n.toString(), e:e1.toString(), c:c1.toString(), e2:e2.toString(), c2:c2.toString() });
    truthy('rsa common modulus', r.evidence.includes('12345678'));
  })();
  // JWT weak-secret brute.
  (() => {
    const h=Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const p=Buffer.from('{"user":"admin"}').toString('base64url');
    const sig=createHmac('sha256','secret').update(`${h}.${p}`).digest('base64url');
    truthy('jwt brute HS256 secret', /secret/.test(jwtTool({ token:`${h}.${p}.${sig}` }).report));
  })();
  // Hash dictionary crack.
  truthy('hash md5 dict crack', hashCrack({ hash: createHash('md5').update('password').digest('hex') }).report.includes('password'));
  // Hash length-extension — forged digest must equal the real hash of prefix‖suffix.
  for (const algo of ['md5', 'sha1', 'sha256']) {
    const secret = Buffer.from('s3cr3t_key_42'), message = Buffer.from('role=guest');
    const origHex = createHash(algo).update(Buffer.concat([secret, message])).digest('hex');
    const r = lengthExtend({ algo, origHex, origLen: secret.length + message.length, append: '&role=admin' });
    const suffix = Buffer.from(r.appendedHex, 'hex');
    const real = createHash(algo).update(Buffer.concat([secret, message, suffix])).digest('hex');
    truthy(`length-extension ${algo}`, real === r.forgedHex);
  }
  // base58 / base62 / quoted-printable / html entities.
  eq('base58 decode', decode('base58', '2NEpo7TZRRrLZSi2U'), 'Hello World!');
  const b62enc = s => { const AL = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'; let x = 0n; for (const b of Buffer.from(s)) x = x * 256n + BigInt(b); let o = ''; while (x > 0n) { o = AL[Number(x % 62n)] + o; x /= 62n; } return o || '0'; };
  eq('base62 decode', decode('base62', b62enc('CTF{b62}')), 'CTF{b62}');
  eq('quoted-printable', decode('qp', 'CTF=7Bqp=7D'), 'CTF{qp}');
  eq('html entities', decode('html', '&#67;&#84;&#70;&#x7b;h&amp;i&#x7d;'), 'CTF{h&i}');
  // ECC ECDLP on a tiny curve: y²=x³+2x+2 mod 17, G=(5,1), order 19, k=9.
  (() => {
    const p=17n,a=2n; const inv=(x)=>{x=((x%p)+p)%p;for(let i=1n;i<p;i++)if(x*i%p===1n)return i;return 1n;};
    const add=(P,Q)=>{ if(!P)return Q; if(!Q)return P; const [x1,y1]=P,[x2,y2]=Q; if(x1===x2&&(y1+y2)%p===0n)return null; let m; if(x1===x2&&y1===y2)m=(3n*x1*x1+a)*inv(2n*y1)%p; else m=((y2-y1+p)%p)*inv(((x2-x1)%p+p)%p)%p; m=((m%p)+p)%p; const x3=((m*m-x1-x2)%p+p)%p,y3=((m*(x1-x3)-y1)%p+p)%p; return [x3,y3]; };
    const mul=(k,P)=>{let R=null,b=P;while(k>0n){if(k&1n)R=add(R,b);b=add(b,b);k>>=1n;}return R;};
    const G=[5n,1n]; const Q=mul(9n,G);
    const r=eccSolve({ p:'17',a:'2',b:'2',Gx:'5',Gy:'1',Qx:Q[0].toString(),Qy:Q[1].toString(),order:'19' });
    truthy('ecc ECDLP recovers k=9', r.evidence.trim()==='9');
  })();
  // autoSolve: detects RSA from free-text n/e/c (plaintext "A", matched by a regex format).
  truthy('autoSolve → RSA from text', autoSolve({ data: 'n = 3233\ne = 17\nc = 2790', flagFormat: '[A-Z]' }).solved);
  // autoSolve: layered base64 encoding.
  (() => {
    const inner = Buffer.from('CTF{autosolve_wins}').toString('base64');
    const outer = Buffer.from(inner).toString('base64');
    const r = autoSolve({ data: `هذا هو التحدي: ${outer}`, flagFormat: 'CTF{...}' });
    truthy('autoSolve → layered base64', r.solved && r.flag === 'CTF{autosolve_wins}');
  })();
  // autoSolve: full MT19937 challenge (array + ciphertext) end-to-end.
  (() => {
    const U=x=>x>>>0; const mt=new Array(624); mt[0]=U(0xBADC0DE);
    for(let i=1;i<624;i++) mt[i]=U((1812433253*(mt[i-1]^(mt[i-1]>>>30))+i));
    let idx=624; const g=()=>{if(idx>=624){for(let k=0;k<624;k++){const y=U((mt[k]&0x80000000)|(mt[(k+1)%624]&0x7fffffff));mt[k]=U(mt[(k+397)%624]^(y>>>1));if(y&1)mt[k]=U(mt[k]^0x9908b0df);}idx=0;}let y=mt[idx++];y^=y>>>11;y^=(y<<7)&0x9d2c5680;y^=(y<<15)&0xefc60000;y^=y>>>18;return U(y);};
    const leak=[];for(let i=0;i<624;i++)leak.push(g());
    const pt=Buffer.from('CTF{full_auto_mt}'); const ks=Buffer.alloc(pt.length);
    const keystream=[];for(let i=0;i<Math.ceil(pt.length/4);i++)keystream.push(g());
    const keyBytes=Buffer.alloc(keystream.length*4);keystream.forEach((v,i)=>keyBytes.writeUInt32LE(v>>>0,i*4));
    for(let i=0;i<pt.length;i++)ks[i]=pt[i]^keyBytes[i];
    const notes=`leak = [${leak.join(', ')}]\nct = ${ks.toString('hex')}`;
    const r=autoSolve({ data: notes, flagFormat: 'CTF{...}' });
    truthy('autoSolve → full MT19937 + XOR', r.solved && r.flag==='CTF{full_auto_mt}');
  })();
  // script tool: reverse a per-byte transform (×29 then XOR) to recover the flag.
  (() => {
    const pt='CTF{reversed}'; const K=[11,22,33,44,55,66,77,88,99,110,121,132,143];
    const inv29=(()=>{for(let x=1;x<256;x++)if((29*x)&0xff)if((29*x)%256===1)return x;return 1;})();
    const target=[...pt].map((ch,i)=>((ch.charCodeAt(0)*29)&0xff)^K[i]);
    const code=`const T=${JSON.stringify(target)},K=${JSON.stringify(K)},inv=${inv29};`+
      `const s=T.map((t,i)=>((t^K[i])*inv)&0xff);print(String.fromCharCode(...s));`;
    truthy('script reverses ×29+XOR transform', runScript({ code, flagFormat:'CTF{...}' }).evidence.includes('CTF{reversed}'));
  })();
  // script sandbox: process/require are not reachable.
  truthy('script sandbox blocks process', /خطأ|undefined/.test(runScript({ code:'print(typeof process)' }).report) || runScript({ code:'print(typeof process)' }).evidence.includes('undefined'));
  // Experience memory: solving teaches a fingerprint→method, exportable/importable.
  (() => {
    const inner = Buffer.from('CTF{learn_me}').toString('base64'); const outer = Buffer.from(inner).toString('base64');
    const r1 = autoSolve({ data: outer, flagFormat: 'CTF{...}' });
    truthy('experience: solved once', r1.solved && r1.flag === 'CTF{learn_me}');
    const fp = fingerprintChallenge(outer, null);
    truthy('experience: method recorded for fingerprint', suggestMethods(fp).includes('auto_decode'));
    const snap = exportExperience();
    truthy('experience: export is non-empty', Object.keys(snap).length > 0);
    _experience.clear(); importExperience(snap);
    truthy('experience: survives export→import', suggestMethods(fp).includes('auto_decode'));
  })();
  // Multi-part: assemble CTF{A_B_C} from a base64 part and an RSA e=3 cube-root part.
  (() => {
    const A = 'xyz'; const b64 = Buffer.from(A).toString('base64');
    const mc = BigInt('0x' + Buffer.from('abcde').toString('hex')); const cc = mc ** 3n; const nc = cc + 12345n;
    const data = `الجزء A: base64\n${b64}\nالجزء B: RSA\nn = ${nc}\ne = 3\nc = ${cc}\nالجزء B هو الرسالة.`;
    const r = multipartSolve({ data, flagFormat: 'CTF{A_B}' });
    truthy('multipart assembles CTF{A_B}', r.solved && r.flag === 'CTF{xyz_abcde}');
  })();
  // Self-authored tool: once defined (general, reads `data`), autoSolve uses it on a NEW challenge.
  (() => {
    const encShift = s => Buffer.from([...Buffer.from(s)].map(b => (b + 1) & 0xff)).toString('hex');
    const code = 'const h=(data.match(/[0-9a-f]{6,}/i)||[""])[0]; const b=hexToBytes(h).map(x=>(x-1)&0xff); print(fromBytes(b));';
    defineLearnedTool('shift_dec', code, 'ENC:');
    const challenge = 'ENC: ' + encShift('CTF{learned_tool}');          // a flag the agent never saw
    const r = autoSolve({ data: challenge, flagFormat: 'CTF{...}' });
    truthy('learned tool auto-solves a NEW challenge', r.solved && r.flag === 'CTF{learned_tool}' && String(r.method).startsWith('learned:'));
    const snap = exportExperience(); _learnedTools.clear(); importExperience(snap);
    truthy('learned tool survives export→import', learnedToolsSize() === 1);
  })();
  // Credential recovery: creds are present verbatim or proven by re-hashing.
  (() => {
    const basic = extractCredentials({ data: 'GET / HTTP/1.1\nAuthorization: Basic ' + Buffer.from('admin:s3cret').toString('base64') });
    truthy('creds: HTTP Basic decodes admin:s3cret', basic.found && basic.credentials.some(c => c.username === 'admin' && c.password === 's3cret'));
    const url = extractCredentials({ data: 'connect ftp://bob:hunter2@10.0.0.1/files' });
    truthy('creds: URL user:pass', url.credentials.some(c => c.username === 'bob' && c.password === 'hunter2'));
    const up = extractCredentials({ data: 'USER alice\nPASS letmein\n' });
    truthy('creds: USER/PASS protocol', up.credentials.some(c => c.username === 'alice' && c.password === 'letmein'));
    const json = extractCredentials({ data: '{"username":"root","password":"toor"}' });
    truthy('creds: JSON fields', json.credentials.some(c => c.username === 'root' && c.password === 'toor'));
    // user:md5(password) — cracked WITH proof (password "secret").
    const h = createHash('md5').update('secret').digest('hex');
    const cracked = extractCredentials({ data: `admin:${h}` });
    truthy('creds: cracks user:md5 with proof', cracked.credentials.some(c => c.username === 'admin' && c.password === 'secret' && /md5/.test(c.source)));
    // Honesty: an uncrackable random hash yields NO fabricated credential.
    const rnd = createHash('sha256').update('x7$Zq!9w_not_in_wordlist_'+Date.now()).digest('hex');
    const none = extractCredentials({ data: `mystery:${rnd}` });
    truthy('creds: no fabrication on uncrackable hash', !none.credentials.some(c => c.password));
  })();
  // script tool solves a real reversing challenge using the sha256 helper (key from hash).
  (() => {
    const code = `
      const P=[13,6,10,7,15,3,11,17,9,12,5,14,2,0,16,8,1,18,4];
      const KEY=sha256('ctf-829chq');
      const T=[196,115,55,214,59,0,199,128,248,99,209,14,133,222,14,62,70,77,154];
      const n=P.length, ror=(x,k)=>{k%=8;return((x>>k)|(x<<(8-k)))&0xff;};
      let inv=1; for(let i=1;i<256;i++) if((53*i)%256===1){inv=i;break;}
      const z=new Array(n); for(let i=0;i<n;i++) z[n-1-i]=ror(T[i],(i%7)+1);
      const y=z.map((v,i)=>v^KEY[i%32]); const x=new Array(n);
      for(let i=0;i<n;i++) x[P[i]]=y[i];
      const b=x.map(v=>(((v-11)&0xff)*inv)&0xff);
      print(fromBytes(b));`;
    truthy('script solves sha256-key reversing', runScript({ code, flagFormat:'CTF{...}' }).evidence.includes('CTF{rmb7vh3xqgkbrq}'));
  })();
  // ECB detection: a repeated 16-byte block.
  (() => { const blk='00112233445566778899aabbccddeeff'; const r=ecbDetect({ dataHex: blk+blk+'0f0e0d0c0b0a09080706050403020100'+blk });
    truthy('ecbDetect flags repeated block', /ECB/.test(r.report)); })();
  // Many-time-pad: MANY ciphertexts under ONE non-repeating keystream (nonce reuse).
  (() => {
    const L=23; const ks=Buffer.alloc(L); let sd=12345; for(let i=0;i<L;i++){sd=(sd*1103515245+12345)&0x7fffffff;ks[i]=(sd>>>16)&0xff;}
    const msgs=['the quick brown fox ok!','a secret message is here','many messages same key!','never reuse a keystream!','attack at dawn tomorrow!','the weather is nice todae','please send help quickly!','meeting is at noon sharp!','the answer is forty two..','we will win this contest!','coffee is life you know!!','reading books is amazing!','the ocean is deep and bl','programming is very funny','good morning everyone yay','CTF{nonce_reuse_is_bad}'].map(s=>Buffer.from(s.slice(0,L).padEnd(L,' ')));
    const x=(p)=>{const o=Buffer.alloc(L);for(let i=0;i<L;i++)o[i]=p[i]^ks[i];return o.toString('hex');};
    // Statistical MTP recovers the readable body; rare edge chars may need manual cleanup.
    truthy('manyTimePad recovers flag body', manyTimePad({ ciphertexts:msgs.map(x), flagFormat:'CTF{...}' }).evidence.includes('nonce_reuse_is_bad'));
  })();
  // Discrete log via BSGS: 5^10 mod 1019.
  (() => { const p=1019n,g=5n,x=10n; const h=(function mp(b,e,m){b%=m;let r=1n;while(e>0n){if(e&1n)r=r*b%m;b=b*b%m;e>>=1n;}return r;})(g,x,p);
    truthy('discreteLog BSGS', discreteLog({ g:'5', h:h.toString(), p:'1019' }).evidence.trim()==='10'); })();
  // CRT: x≡2 mod 3, x≡3 mod 5, x≡2 mod 7 → 23.
  eq('crt combine', crtSolve({ remainders:[2,3,2], moduli:[3,5,7] }).evidence.split('\n')[0], '23');
  // Pohlig–Hellman discrete log with smooth order (p=1013, order 1012=2²·11·23).
  (() => { const p=1013n,g=3n,x=777n; const mp=(b,e,m)=>{b%=m;let r=1n;while(e>0n){if(e&1n)r=r*b%m;b=b*b%m;e>>=1n;}return r;}; const h=mp(g,x,p);
    const r=discreteLog({ g:'3', h:h.toString(), p:'1013' }); truthy('discreteLog Pohlig-Hellman', mp(3n,BigInt(r.evidence.trim()),1013n)===h); })();
  // Rabin: c=m² mod n, recover flag among the 4 roots (n > m so no reduction loss).
  (() => { const p=1000000007n,q=1000000009n,n=p*q; const m=BigInt('0x'+Buffer.from('CTF{rb}').toString('hex')); const c=m*m%n;
    truthy('rabin recovers flag', rabinSolve({ n:n.toString(), c:c.toString(), p:p.toString(), q:q.toString(), flagFormat:'CTF{...}' }).evidence.includes('CTF{rb}')); })();
  // ECM factorization: finds a nontrivial factor of a semiprime.
  (() => { const d = ecmFactor(1000003n * 1000033n, 5000, 40); truthy('ecm factors semiprime', d !== null && (1000003n * 1000033n) % d === 0n && d > 1n && d < 1000003n * 1000033n); })();
  // Pollard p-1 factoring (smooth p-1): p=1000003 (p-1=2·3·166667), q=1000033.
  (() => { const r=rsaSolve({ n:(1000003n*1000033n).toString(), e:'65537', c:'2' }); truthy('rsa via pollard p-1 path factors', /عوامل n/.test(r.report)); })();
  // Substitution: best-effort statistical break recovers most of a long English text.
  (() => {
    const pt='THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG WHILE THE EARLY MORNING SUN RISES OVER THE QUIET RIVER AND THE CHILDREN PLAY NEAR THE OLD STONE BRIDGE THAT CROSSES INTO THE ANCIENT FOREST WHERE MANY SECRETS REMAIN HIDDEN FROM THOSE WHO NEVER BOTHER TO LOOK BENEATH THE SURFACE OF THINGS';
    const alpha='ABCDEFGHIJKLMNOPQRSTUVWXYZ'; const map={}; const sh='QWERTYUIOPASDFGHJKLZXCVBNM';
    [...alpha].forEach((c,i)=>map[c]=sh[i]);
    const ct=pt.replace(/[A-Z]/g,c=>map[c]);
    const out=substitution({ data: ct }).evidence.toUpperCase();
    let match=0,tot=0; for(let i=0;i<pt.length;i++){ if(/[A-Z]/.test(pt[i])){ tot++; if(out.includes(pt.slice(i,i+1)) && out.length>pt.length){} } }
    // count letter-position agreement on the recovered plaintext tail
    const rec=substitution({ data: ct }).evidence.split('\n').pop().toUpperCase();
    let agree=0,n=0; for(let i=0;i<Math.min(pt.length,rec.length);i++){ if(/[A-Z]/.test(pt[i])){ n++; if(pt[i]===rec[i])agree++; } }
    truthy(`substitution recovers majority (${Math.round(100*agree/n)}%)`, agree/n>0.5);
  })();

  const r1 = buildFlagRegex('');
  truthy('default flag regex matches flag{..}', findFlag('here is flag{abc_123}!', r1) === 'flag{abc_123}');
  const r2 = buildFlagRegex('CTF{...}');
  eq('template CTF{...}', findFlag('x CTF{y_1} z', r2), 'CTF{y_1}');
  // Placeholder bodies (A_B_C, xxx, …) must be treated as wildcards, not literals.
  eq('template CTF{A_B_C}', findFlag('x CTF{ddbqw_gxfi_eyugfmi} y', buildFlagRegex('CTF{A_B_C}')), 'CTF{ddbqw_gxfi_eyugfmi}');
  eq('template flag{xxx}', findFlag('flag{real_123}', buildFlagRegex('flag{xxx}')), 'flag{real_123}');
  truthy('wrapper does not demand literal body', Boolean(findFlag('CTF{anything_here}', buildFlagRegex('CTF{A_B_C}'))));
  const r3 = buildFlagRegex('picoCTF{');
  eq('prefix picoCTF{', findFlag('a picoCTF{w00t} b', r3), 'picoCTF{w00t}');

  eq('parseAction object', JSON.stringify(parseAction('```json\n{"action":"http","args":{"url":"/"}}\n```')), JSON.stringify({ action: 'http', args: { url: '/' } }));
  eq('parseAction nested braces', parseAction('noise {"action":"decode","args":{"scheme":"base64","data":"{x}"}} tail').args.data, '{x}');
  truthy('parseAction junk → null', parseAction('no json here') === null);

  const af = analyzeFile(Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]), Buffer.from('....flag{in_file}....')]), buildFlagRegex(''), 't.png');
  truthy('analyzeFile detects PNG', /PNG image/.test(af.report));
  truthy('analyzeFile finds flag in strings', af.evidence.includes('flag{in_file}'));

  // Mock-model loop: model blindly base64-decodes then submits → honesty gate passes.
  (async () => {
    const payload = Buffer.from('flag{loop_ok}').toString('base64');
    const scripted = [
      `{"thought":"decode","action":"decode","args":{"scheme":"base64","data":"${payload}"}}`,
      `{"thought":"submit","action":"submit","args":{"flag":"flag{loop_ok}"}}`,
    ];
    let idx = 0;
    const res = await solveCtf({ flagFormat: 'flag{...}', notes: 'decode this', callModel: async () => ({ ok: true, text: scripted[idx++] }) });
    truthy('loop solves via decode+submit', res.solved && res.flag === 'flag{loop_ok}');

    // Honesty gate: model submits a made-up flag never seen in evidence → rejected, then gives up.
    let j = 0;
    const scripted2 = [
      `{"action":"submit","args":{"flag":"flag{made_up}"}}`,
      `{"action":"give_up","args":{"reason":"no data"}}`,
    ];
    const res2 = await solveCtf({ flagFormat: 'flag{...}', callModel: async () => ({ ok: true, text: scripted2[j++] }) });
    truthy('honesty gate rejects fabricated flag', !res2.solved);
    truthy('rejected step recorded', res2.steps.some(s => s.type === 'rejected'));

    // Padding oracle: recover plaintext from a real AES-128-CBC oracle (no key).
    {
      const key = randomBytes(16), iv = randomBytes(16);
      const pt = Buffer.from('CTF{padding_oracle_pwned}');
      const cipher = createCipheriv('aes-128-cbc', key, iv); const bodyEnc = Buffer.concat([cipher.update(pt), cipher.final()]);
      const full = Buffer.concat([iv, bodyEnc]);
      const oracle = async hex => { const d = Buffer.from(hex, 'hex'); const ivb = d.subarray(0, 16), ctb = d.subarray(16); try { const dec = createDecipheriv('aes-128-cbc', key, ivb); dec.setAutoPadding(true); dec.update(ctb); dec.final(); return true; } catch { return false; } };
      const r = await paddingOracleDecrypt({ ciphertextHex: full.toString('hex'), blockSize: 16, oracle });
      truthy('padding oracle recovers plaintext', r.plaintext.toString('latin1') === 'CTF{padding_oracle_pwned}');
    }

    // Solution cache: a script-solved challenge replays deterministically on retry.
    {
      const notes = 'secret value X=5 — compute the flag', fmt = 'CTF{...}';
      const code = 'print("CTF{cached_"+((data.match(/\\d+/)||["0"])[0])+"}")';
      const scripted = [`{"action":"script","args":{"code":${JSON.stringify(code)}}}`];
      const run1 = await solveCtf({ flagFormat: fmt, notes, callModel: async () => ({ ok: true, text: scripted[0] }) });
      truthy('cache: first run solves via script', run1.solved && run1.flag === 'CTF{cached_5}');
      // Second run — model only surrenders, but the cached script must replay and solve.
      const run2 = await solveCtf({ flagFormat: fmt, notes, callModel: async () => ({ ok: true, text: '{"action":"give_up","args":{"reason":"n/a"}}' }) });
      truthy('cache: retry replays deterministically', run2.solved && run2.flag === 'CTF{cached_5}' && run2.reason === 'cached-replay');
    }

    // Web recon: a flag hidden in /robots.txt of a local test server is found.
    {
      const http = await import('node:http');
      const srv = http.createServer((rq, rs) => {
        if (rq.url === '/robots.txt') { rs.writeHead(200); rs.end('User-agent: *\nDisallow: /secret\n# CTF{web_recon_works}'); }
        else if (rq.url === '/app.js') { rs.writeHead(200, { 'content-type': 'application/javascript' }); rs.end('const token="CTF{hidden_in_js}";console.log(token);'); }
        else { rs.writeHead(200, { 'content-type': 'text/html' }); rs.end('<html><body><script src="/app.js"></script><a href="/page2">x</a></body></html>'); }
      });
      await new Promise(r => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;
      const wr = await webRecon({ target: `http://127.0.0.1:${port}/`, flagFormat: 'CTF{...}' });
      truthy('web_recon finds flag (robots.txt or crawled JS)', wr.flag === 'CTF{web_recon_works}' || wr.flag === 'CTF{hidden_in_js}');
      // crawl-only: no robots flag, flag lives in a linked JS file → discovery must find it
      const srv2 = http.createServer((rq, rs) => {
        if (rq.url === '/bundle.js') { rs.writeHead(200, { 'content-type': 'application/javascript' }); rs.end('var x=1; /* CTF{crawled_js} */'); }
        else if (rq.url === '/robots.txt') { rs.writeHead(404); rs.end('no'); }
        else { rs.writeHead(200, { 'content-type': 'text/html' }); rs.end('<html><head><script src="/bundle.js"></script></head></html>'); }
      });
      await new Promise(r => srv2.listen(0, '127.0.0.1', r));
      const p2 = srv2.address().port;
      const wr2 = await webRecon({ target: `http://127.0.0.1:${p2}/`, flagFormat: 'CTF{...}' });
      truthy('web_recon crawls linked JS for flag', wr2.flag === 'CTF{crawled_js}');
      await new Promise(r => srv.close(r)); await new Promise(r => srv2.close(r));
    }

    console.log(`\n${fail === 0 ? '✅ ALL PASS' : '❌ FAILURES'} — ${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
  })();
}
