// Quick scan: sqlmap CLI parsing, server-side scope enforcement and request validation.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const workDir = await mkdtemp(path.join(os.tmpdir(), 'reasonix-quick-'));
const configPath = path.join(workDir, 'config.json');
await writeFile(configPath, JSON.stringify({ allowedTargets: ['allowed.example'] }));
process.env.NODE_ENV = 'development';
process.env.REASONIX_TENANT_ID = 'qa-tenant';
process.env.REASONIX_DATA_KEY = 'cd'.repeat(32);
process.env.REASONIX_CONFIG_PATH = configPath;
process.env.REASONIX_AUDIT_LOG_PATH = path.join(workDir, 'audit.log');

const { default: scanner, parseSqlmapCliFindings, parseSqlmapDump, parseDalfoxOutput, tenantScopeFor } =
  await import(`./scan-server.mjs?quick=${Date.now()}`);

/* ---- sqlmap enumeration + dump parsing (used by the bounded extraction proof) ---- */
const enumDump = parseSqlmapDump([
  'back-end DBMS: MySQL >= 5.0',
  'current database:    shopdb',
  'available databases [2]:',
  '[*] information_schema',
  '[*] shopdb',
  '',
  'Database: shopdb',
  '[2 tables]',
  '+----------+', '| products |', '| users    |', '+----------+',
].join('\n'));
assert.equal(enumDump.dbms, 'MySQL >= 5.0');
assert.equal(enumDump.currentDb, 'shopdb');
assert.deepEqual(enumDump.databases, ['information_schema', 'shopdb']);
assert.deepEqual(enumDump.tables, ['products', 'users']);
const rowDump = parseSqlmapDump([
  'Database: shopdb', 'Table: users', '[3 entries]',
  '+----+------------------+----------+', '| id | email            | username |',
  '+----+------------------+----------+', '| 1  | admin@demo.local | admin    |',
  '| 2  | a@demo.local     | alice    |', '+----+------------------+----------+',
].join('\n')).dump;
assert.equal(rowDump.table, 'users');
assert.deepEqual(rowDump.columns, ['id', 'email', 'username']);
assert.equal(rowDump.rows.length, 2);
assert.deepEqual(rowDump.rows[0], ['1', 'admin@demo.local', 'admin']);
assert.equal(parseSqlmapDump('nothing here').dump, null);

/* ---- dalfox JSON → XSS findings (verified high, reflected medium); junk ignored ---- */
const dalfox = parseDalfoxOutput(JSON.stringify([
  { type: 'V', param: 'q', data: 'https://t/?q=<svg/onload=alert(1)>', cwe: 'CWE-79' },
  { type: 'R', param: 'name', data: 'https://t/?name=x' },
  { type: 'X', param: 'ignore', data: 'y' },
]), 'https://t/');
assert.equal(dalfox.length, 2);
assert.equal(dalfox[0].sev, 'high');
assert.equal(dalfox[0].cwe, 'CWE-79');
assert.equal(dalfox[1].sev, 'medium');
assert.equal(parseDalfoxOutput('', 'https://t/').length, 0);
assert.equal(parseDalfoxOutput('not json at all', 'https://t/').length, 0);
// JSONL form is also accepted.
assert.equal(parseDalfoxOutput('{"type":"V","param":"a","data":"https://t/?a=1"}', 'https://t/').length, 1);

/* ---- sqlmap summary: two techniques on one parameter collapse into one finding ---- */
const confirmed = parseSqlmapCliFindings([
  '[11:18:01] [INFO] testing connection to the target URL',
  'sqlmap identified the following injection point(s) with a total of 21 HTTP(s) requests:',
  '---',
  'Parameter: id (GET)',
  '    Type: boolean-based blind',
  '    Title: AND boolean-based blind - WHERE or HAVING clause',
  '    Payload: id=1 AND 8426=8426',
  '',
  '    Type: error-based',
  '    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)',
  "    Payload: id=1 AND EXTRACTVALUE(1,CONCAT(0x5c,0x71))",
  '---',
  'Parameter: cat (POST)',
  '    Type: UNION query',
  '    Title: Generic UNION query (NULL) - 3 columns',
  '    Payload: cat=2 UNION ALL SELECT NULL,NULL,NULL-- -',
  '---',
].join('\n'), 'http://shop.example/product?id=1');
assert.equal(confirmed.confirmed, 3);
assert.equal(confirmed.heuristic, 0);
assert.deepEqual(confirmed.findings.map(finding => finding.k), ['sql-injection-quick-id', 'sql-injection-quick-cat']);
assert.ok(confirmed.findings.every(finding => finding.sev === 'high' && finding.cwe === 'CWE-89' && finding.real === true));
assert.match(confirmed.findings[0].title, /"id" \(GET\)/u, 'parameter name and place are kept separate');
assert.ok(confirmed.findings[0].evidence.includes('Technique: boolean-based blind'));
assert.ok(confirmed.findings[0].evidence.includes('Technique: error-based'));
assert.ok(confirmed.findings[1].evidence.includes('Parameter: cat (POST)'));

/* ---- heuristic-only output becomes one unconfirmed medium signal ---- */
const heuristic = parseSqlmapCliFindings(
  "[11:18:01] [INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')\n" +
  "[11:18:01] [WARNING] GET parameter 'id' does not seem to be injectable", 'http://shop.example/?id=1');
assert.equal(heuristic.confirmed, 0);
assert.equal(heuristic.heuristic, 1);
assert.equal(heuristic.findings[0].k, 'sql-injection-heuristic-id');
assert.equal(heuristic.findings[0].sev, 'medium');
assert.ok(heuristic.findings[0].evidence.includes('Possible DBMS: MySQL'));
assert.deepEqual(parseSqlmapCliFindings('', 'http://shop.example/').findings, []);

/* ---- scope helper honours REASONIX_CONFIG_PATH ---- */
assert.equal(tenantScopeFor('https://allowed.example/', 'qa-tenant').ok, true);
assert.equal(tenantScopeFor('https://api.allowed.example/', 'qa-tenant').ok, true);
assert.equal(tenantScopeFor('https://other.example/', 'qa-tenant').reason, 'outside-tenant-allowlist');

/* ---- HTTP: anonymous quick scans stay inside the server-side allowlist ---- */
await new Promise(resolve => scanner.listen(0, '127.0.0.1', resolve));
const { port } = scanner.address();
function signedHeaders(user = 'anonymous-127.0.0.1') {
  const issuedAt = String(Date.now());
  const signature = createHmac('sha256', Buffer.from(process.env.REASONIX_DATA_KEY, 'hex'))
    .update([issuedAt, 'qa-tenant', user, '127.0.0.1'].join('\n')).digest('hex');
  return { 'content-type': 'application/json', 'x-reasonix-issued-at': issuedAt, 'x-reasonix-tenant': 'qa-tenant',
    'x-reasonix-user': user, 'x-reasonix-ip': '127.0.0.1', 'x-reasonix-signature': signature };
}
async function quickScan(target) {
  const response = await fetch(`http://127.0.0.1:${port}/quick-scan`, {
    method: 'POST', headers: signedHeaders(), body: JSON.stringify({ target }) });
  return { status: response.status, body: await response.json() };
}
try {
  const outside = await quickScan('https://outside-scope.example/?id=1');
  assert.equal(outside.status, 403, 'targets outside the allowlist are refused before any tool runs');
  assert.equal(outside.body.error, 'target-outside-tenant-scope');
  const invalid = await quickScan('not a target');
  assert.equal(invalid.status, 400, 'invalid targets are rejected with 400');
  // Refusals must not consume the per-IP quick-scan budget or leave a target lock behind.
  for (let attempt = 0; attempt < 6; attempt++)
    assert.equal((await quickScan('https://outside-scope.example/')).status, 403);
} finally {
  await new Promise(resolve => scanner.close(resolve));
  await rm(workDir, { recursive: true, force: true });
}

console.log('quick scan sqlmap parsing, allowlist enforcement, and request validation checks passed');
