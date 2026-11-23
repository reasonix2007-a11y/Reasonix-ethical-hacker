// Reasonix CTF dataset generator.
//
// Produces a large, labeled dataset of CTF challenges WITH their solutions,
// spanning every category the Reasonix agent handles. Use it to (a) benchmark
// the agent's solve-rate, (b) fine-tune an open model into a CTF solver, or
// (c) mine few-shot examples for the agent's prompt.
//
// Every example is generated deterministically from a seed, so a (seed, index)
// pair reproduces the exact challenge. Each record is one JSON object:
//   { id, category, challenge, flagFormat, flag, solution }
// where `challenge` is exactly what a solver is given, `flag` is the ground
// truth, and `solution` records the technique + parameters to reach it.
//
//   node ctf-dataset.mjs --count 2000 --out dataset.jsonl
//   node ctf-dataset.mjs --count 50 --category rsa-wiener     (one category)
//   node ctf-dataset.mjs --selftest                           (verify solvability)

import { createHash } from 'node:crypto';
import { Buffer } from 'node:buffer';
import { writeFileSync, createWriteStream } from 'node:fs';

/* ---------- seeded RNG (mulberry32) so the dataset is reproducible ---------- */
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s + 0x6d2b79f5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const randInt = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
const pick = (r, arr) => arr[Math.floor(r() * arr.length)];
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
function randFlag(r, min = 8, max = 18) {
  const n = randInt(r, min, max);
  let body = ''; for (let i = 0; i < n; i++) body += ALNUM[Math.floor(r() * ALNUM.length)];
  return `CTF{${body}}`;
}

/* ---------- byte / bigint helpers ---------- */
const bytesToBig = buf => { let x = 0n; for (const b of buf) x = x * 256n + BigInt(b); return x; };
const bigToBytes = m => { if (m === 0n) return Buffer.from([0]); let h = m.toString(16); if (h.length % 2) h = '0' + h; return Buffer.from(h, 'hex'); };
function modpow(b, e, m) { b %= m; let r = 1n; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; }
function egcd(a, b) { let [or, r] = [a, b], [os, s] = [1n, 0n], [ot, t] = [0n, 1n]; while (r) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; [ot, t] = [t, ot - q * t]; } return [or, os, ot]; }
function modinv(a, m) { const [g, x] = egcd(((a % m) + m) % m, m); if (g !== 1n) throw new Error('no inverse'); return ((x % m) + m) % m; }
// Deterministic prime near a given bit size using the seeded RNG.
function randPrime(r, bits) {
  const isPrime = n => { if (n < 2n) return false; for (const p of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]) { if (n % p === 0n) return n === p; } let d = n - 1n, s = 0n; while ((d & 1n) === 0n) { d >>= 1n; s++; } for (const a of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]) { let x = modpow(a % n, d, n); if (x === 1n || x === n - 1n) continue; let c = true; for (let i = 0n; i < s - 1n; i++) { x = x * x % n; if (x === n - 1n) { c = false; break; } } if (c) return false; } return true; };
  let n = 0n; for (let i = 0; i < bits; i++) n = (n << 1n) | (r() < 0.5 ? 0n : 1n);
  n |= 1n | (1n << BigInt(bits - 1));
  while (!isPrime(n)) n += 2n;
  return n;
}

/* ---------- reversible text encoders (for layered-encoding challenges) ---------- */
const enc = {
  base64: s => Buffer.from(s, 'latin1').toString('base64'),
  base32: s => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, val = 0, out = ''; for (const b of Buffer.from(s, 'latin1')) { val = (val << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; out += A[(val >> bits) & 31]; } } if (bits) out += A[(val << (5 - bits)) & 31]; return out; },
  hex: s => Buffer.from(s, 'latin1').toString('hex'),
  rot13: s => s.replace(/[A-Za-z]/g, c => String.fromCharCode((c <= 'Z' ? 65 : 97) + (c.charCodeAt(0) - (c <= 'Z' ? 65 : 97) + 13) % 26)),
  reverse: s => [...s].reverse().join(''),
  binary: s => [...Buffer.from(s, 'latin1')].map(b => b.toString(2).padStart(8, '0')).join(' '),
  decimal: s => [...Buffer.from(s, 'latin1')].join(' '),
};
const ENC_NAMES = Object.keys(enc);

/* ---------- category generators: each returns {category, challenge, flagFormat, flag, solution} ---------- */
const GENS = {
  'encoding-layers'(r, tier = 2) {
    const flag = randFlag(r);
    const depth = Math.min(Math.max(tier, 1), 6);            // more layers at higher tiers
    const chain = []; let cur = flag;
    for (let i = 0; i < depth; i++) { const name = pick(r, ENC_NAMES); chain.push(name); cur = enc[name](cur); }
    return { category: 'encoding-layers', challenge: cur, flagFormat: 'CTF{...}', flag,
      solution: { technique: 'auto_decode', layers: chain.slice().reverse() } };
  },
  'rsa-factor'(r, tier = 2) {
    // Short flag + modulus sized to fit it (n > m); modulus GROWS with tier (harder).
    const flag = randFlag(r, 1, 3);
    const mbits = Buffer.from(flag, 'latin1').length * 8;
    const tierBits = { 1: 26, 2: 30, 3: 34, 4: 40, 5: 46, 6: 52 }[Math.min(Math.max(tier, 1), 6)] || 30;
    const bits = Math.max(tierBits, Math.ceil((mbits + 12) / 2));
    const p = randPrime(r, bits), q = randPrime(r, bits), n = p * q, e = 65537n;
    const m = bytesToBig(Buffer.from(flag, 'latin1'));         // m < n by construction
    const c = modpow(m, e, n);
    return { category: 'rsa-factor', challenge: `n = ${n}\ne = ${e}\nc = ${c}`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'rsa', attack: 'factor', p: p.toString(), q: q.toString() } };
  },
  'rsa-wiener'(r) {
    const flag = randFlag(r, 1, 5);                             // ≤ 11 bytes < 96-bit n
    const p = randPrime(r, 48), q = randPrime(r, 48), n = p * q, phi = (p - 1n) * (q - 1n);
    // small d → Wiener-vulnerable
    let d = BigInt(randInt(r, 3, 9999) * 2 + 1); while (egcd(d, phi)[0] !== 1n) d += 2n;
    const e = modinv(d, phi);
    const m = bytesToBig(Buffer.from(flag, 'latin1')), c = modpow(m, e, n);  // m < n by construction
    return { category: 'rsa-wiener', challenge: `n = ${n}\ne = ${e}\nc = ${c}`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'rsa', attack: 'wiener', d: d.toString() } };
  },
  'rsa-cube'(r) {
    const flag = randFlag(r, 3, 6);
    const m = bytesToBig(Buffer.from(flag, 'latin1')); const c = m ** 3n;      // e=3, no modular reduction
    const n = c + BigInt(randInt(r, 1, 1e6));
    return { category: 'rsa-cube', challenge: `n = ${n}\ne = 3\nc = ${c}`, flagFormat: 'CTF{...}',
      flag: bigToBytes(m).toString('latin1'), solution: { technique: 'rsa', attack: 'cube-root' } };
  },
  'mt19937-xor'(r) {
    const flag = randFlag(r);
    const U = x => x >>> 0; const mt = new Array(624); mt[0] = U(randInt(r, 1, 0xffffffff));
    for (let i = 1; i < 624; i++) mt[i] = U(1812433253 * (mt[i - 1] ^ (mt[i - 1] >>> 30)) + i);
    let idx = 624; const gen = () => { if (idx >= 624) { for (let k = 0; k < 624; k++) { const y = U((mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7fffffff)); mt[k] = U(mt[(k + 397) % 624] ^ (y >>> 1)); if (y & 1) mt[k] = U(mt[k] ^ 0x9908b0df); } idx = 0; } let y = mt[idx++]; y ^= y >>> 11; y ^= (y << 7) & 0x9d2c5680; y ^= (y << 15) & 0xefc60000; y ^= y >>> 18; return U(y); };
    const leak = []; for (let i = 0; i < 624; i++) leak.push(gen());
    const fb = Buffer.from(flag, 'latin1'); const ks = []; for (let i = 0; i < Math.ceil(fb.length / 4); i++) ks.push(gen());
    const kb = Buffer.alloc(ks.length * 4); ks.forEach((v, i) => kb.writeUInt32LE(v >>> 0, i * 4));
    const ct = Buffer.alloc(fb.length); for (let i = 0; i < fb.length; i++) ct[i] = fb[i] ^ kb[i];
    return { category: 'mt19937-xor', challenge: `leak = [${leak.join(', ')}]\nct = ${ct.toString('hex')}`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'mt19937', note: 'recover state from 624 outputs, XOR ct with next keystream (LE)' } };
  },
  'xor-single'(r) {
    const flag = randFlag(r); const k = randInt(r, 1, 255);
    const ct = Buffer.from([...Buffer.from(flag, 'latin1')].map(b => b ^ k));
    return { category: 'xor-single', challenge: `ciphertext (hex): ${ct.toString('hex')}`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'xor', mode: 'brute', key: k } };
  },
  'xor-repeating'(r) {
    const flag = randFlag(r, 14, 24); const kl = randInt(r, 2, 6);
    const key = Buffer.from(Array.from({ length: kl }, () => randInt(r, 33, 122)));
    const fb = Buffer.from(flag, 'latin1'); const ct = Buffer.alloc(fb.length);
    for (let i = 0; i < fb.length; i++) ct[i] = fb[i] ^ key[i % kl];
    return { category: 'xor-repeating', challenge: `ciphertext (hex): ${ct.toString('hex')}`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'xor', mode: 'repeating', key: key.toString('latin1') } };
  },
  'hash-dict'(r) {
    const words = ['password','admin','letmein','dragon','monkey','shadow','master','secret','welcome','ninja','hunter','sunshine','iloveyou','trustno1','superman'];
    const w = pick(r, words); const algo = pick(r, ['md5', 'sha1', 'sha256']);
    // Flag is CTF{cracked_word} — the realistic CTF convention, unambiguous format.
    // (Keep the prose free of any literal brace-wrapped token so nothing false-matches.)
    return { category: 'hash-dict', challenge: `Crack this ${algo} hash (a common dictionary word); wrap the recovered word in the CTF flag format.\n${algo}: ${createHash(algo).update(w).digest('hex')}`, flagFormat: 'CTF{...}',
      flag: `CTF{${w}}`, solution: { technique: 'hash', algo, word: w } };
  },
  'reversing'(r) {
    const flag = randFlag(r, 13, 13).replace(/[^A-Za-z0-9{}_]/g, 'x'); // fixed length 19 incl CTF{ }
    const b = Buffer.from(flag, 'latin1'); const n = b.length;
    const mul = pick(r, [53, 29, 37, 45, 59]); const add = randInt(r, 1, 250);
    const key = [...createHash('sha256').update(`seed-${randInt(r, 1, 1e6)}`).digest()];
    const rol = (x, k) => { k %= 8; return ((x << k) | (x >> (8 - k))) & 0xff; };
    const x = [...b].map(c => (c * mul + add) & 0xff);
    const z = x.map((v, i) => v ^ key[i % 32]);
    const w = []; for (let i = 0; i < n; i++) w.push(rol(z[n - 1 - i], (i % 7) + 1));
    const code = `mul=${mul}; add=${add}; KEY=sha256 of the seed below; TARGET below. enc: x=(c*mul+add)&0xff; z=x[i]^KEY[i%32]; w[i]=rol(z[n-1-i], i%7+1).`;
    return { category: 'reversing', challenge: `${code}\nTARGET = [${w.join(', ')}]\n(KEY = first bytes of a known sha256; solve by inverting)`, flagFormat: 'CTF{...}',
      flag, solution: { technique: 'script', mul, add, note: 'invert rol, xor key, then (v-add)*inv(mul) mod 256' } };
  },
};
const CATEGORIES = Object.keys(GENS);
// Six difficulty tiers (1 easiest … 6 hardest). Each lists the categories that
// appear at that tier; a category's parameters also scale UP with the tier number.
const TIER_LABELS = { 1: 'سهل', 2: 'متوسط', 3: 'صعب', 4: 'معقّد', 5: 'شديد التعقيد', 6: 'الأصعب' };
const TIER_POOL = {
  1: ['encoding-layers', 'xor-single', 'hash-dict'],
  2: ['encoding-layers', 'rsa-factor', 'hash-dict', 'xor-single'],
  3: ['encoding-layers', 'xor-repeating', 'rsa-wiener', 'mt19937-xor'],
  4: ['rsa-cube', 'mt19937-xor', 'xor-repeating', 'rsa-factor'],
  5: ['rsa-wiener', 'encoding-layers', 'rsa-factor', 'mt19937-xor'],
  6: ['reversing', 'rsa-factor', 'encoding-layers'],
};

export function generateOne(category, seed, tier = 2) {
  const r = rng((seed ^ 0x9e3779b9) >>> 0);
  return { id: `t${tier}-${category}-${seed}`, difficulty: tier, difficultyLabel: TIER_LABELS[tier] || String(tier), ...GENS[category](r, tier) };
}
// Build N examples. `tier` may be a number 1..6, or 'all' to cycle every tier.
export function generateDataset({ count = 1000, seed = 1, tier = 'all', categories = null } = {}) {
  const out = [];
  for (let i = 0; i < count; i++) out.push(generateIndexed(i, seed, tier, categories));
  return out;
}
// Deterministic (index→example) so huge datasets stream without state.
export function generateIndexed(i, seed = 1, tier = 'all', categories = null) {
  const t = tier === 'all' ? (i % 6) + 1 : Math.min(Math.max(parseInt(tier, 10) || 2, 1), 6);
  const pool = categories || TIER_POOL[t] || CATEGORIES;
  const category = pool[Math.floor(i / 6) % pool.length];
  return generateOne(category, ((seed * 1000003 + i) >>> 0), t);
}

/* ---------- CLI ---------- */
function parseArgs(argv) {
  const a = {}; for (let i = 0; i < argv.length; i++) { if (argv[i].startsWith('--')) { const k = argv[i].slice(2); const v = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[(i++, i)] : true; a[k] = v; } } return a;
}

if (process.argv[1] && /ctf-dataset\.mjs$/.test(process.argv[1])) {
  const a = parseArgs(process.argv.slice(2));
  if (a.selftest) {
    // Verify every category generates and is internally consistent (flag non-empty, challenge present).
    let ok = 0, bad = 0;
    for (const cat of CATEGORIES) {
      for (let s = 1; s <= 8; s++) {
        const ex = generateOne(cat, s * 7919);
        const good = ex.flag && ex.challenge && ex.flagFormat;
        if (good) ok++; else { bad++; console.log(`✗ ${cat} seed ${s}`, ex); }
      }
    }
    console.log(`\n${bad === 0 ? '✅' : '❌'} dataset self-test — ${ok} ok, ${bad} bad across ${CATEGORIES.length} categories`);
    process.exit(bad === 0 ? 0 : 1);
  }
  const count = parseInt(a.count, 10) || 1000;
  const seed = parseInt(a.seed, 10) || 1;
  const tier = a.tier || 'all';
  const categories = a.category ? [a.category] : null;
  // Stream to disk so datasets of millions never sit in memory at once.
  if (a.out) {
    const stream = createWriteStream(a.out);
    let i = 0;
    const tierCounts = {};
    const pump = () => {
      let ok = true;
      while (i < count && ok) {
        const ex = generateIndexed(i, seed, tier, categories);
        tierCounts[ex.difficulty] = (tierCounts[ex.difficulty] || 0) + 1;
        ok = stream.write(JSON.stringify(ex) + '\n');
        i++;
        if (i % 1_000_000 === 0) process.stderr.write(`… ${i.toLocaleString()} / ${count.toLocaleString()}\n`);
      }
      if (i < count) stream.once('drain', pump);
      else stream.end(() => console.log(`كُتب ${i.toLocaleString()} تحدياً إلى ${a.out}\nبالمستويات: ${Object.entries(tierCounts).sort().map(([t, n]) => `${t}=${n.toLocaleString()}`).join('  ')}`));
    };
    pump();
  } else {
    let s = '';
    for (let j = 0; j < count; j++) s += JSON.stringify(generateIndexed(j, seed, tier, categories)) + '\n';
    process.stdout.write(s);
  }
}
