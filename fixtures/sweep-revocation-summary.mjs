#!/usr/bin/env node
/**
 * Changes the summary fixtures one place at a time and runs the verifier on
 * each: every column of every export row, and every claim of the file (signed
 * again with a throwaway key). Each change must fail; the few that cannot be
 * seen are listed below with the reason. A changed export must fail on the row
 * itself: a count that no longer fits is not enough, because a file written to
 * match the changed export would have the count that fits. A claim of another
 * form (left out, a list, an object, position 0) must fail without an export.
 *
 *   node fixtures/sweep-revocation-summary.mjs
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const VERIFIER = path.join(here, '..', 'verify-revocation-summary.mjs');
const fixture = (name) => path.join(here, name);
const json = (name) => JSON.parse(fs.readFileSync(fixture(name), 'utf8'));
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'summary-sweep-'));
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));

const REMOVED = Symbol('removed');
/** The other values one place is given. */
function others(value, name) {
  const swap = { environment: ['test', 'unknown'], status: ['token_revoked', 'success', 'outcome_reported', 'brand_new'], connection_id: ['conn_fixture0002', 'conn_fixture0001'],
    outcome: ['executed', 'failed', 'unreported'], reported: ['executed', 'failed'], clock: ['application'], reason: ['scope_denied'], not_listed_because: ['app_reported_no_outcomes'] }[name] ?? [];
  const near = typeof value === 'string' ? [`${value}x`, '', value.replace(/\d(?=\D*$)/, (d) => (Number(d) + 1) % 10)]
    : typeof value === 'number' ? [value + 1, value - 1, value + 1000, String(value), 0, -1, 0.5]
      : typeof value === 'boolean' ? [!value] : value === null ? ['x', 0] : [];
  return [REMOVED, null, [value], {}, ...swap, ...near].filter((v) => v === REMOVED || JSON.stringify(v) !== JSON.stringify(value));
}
const show = (v) => (v === REMOVED ? 'removed' : JSON.stringify(v).slice(0, 60));
function put(target, key, v) { if (v !== REMOVED) target[key] = v; else if (Array.isArray(target)) target.splice(key, 1); else delete target[key]; }

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = path.join(dir, 'key.pem');
fs.writeFileSync(pem, publicKey.export({ type: 'spki', format: 'pem' }));
const [head64, claims64] = fs.readFileSync(fixture('revocation-summary-valid.jwt'), 'utf8').trim().split('.');
const claims = JSON.parse(Buffer.from(claims64, 'base64url'));
function sign(payload) {
  const input = `${head64}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), privateKey).toString('base64url')}`;
}

const jobs = [];
const exported = json('summary-audit-export-both-environments.json');
exported.rows.forEach((row, i) => {
  for (const column of Object.keys(row)) {
    for (const v of others(row[column], column)) {
      const doc = structuredClone(exported);
      put(doc.rows[i], column, v);
      // '' and null are one text in chain_input, and nothing reads them apart;
      // "unreported" is a marker the hash does not cover and no count reads.
      const empty = (x) => x === null || x === '';
      const seen = !(empty(v) && empty(row[column])) || ['outcome', 'outcome_for', 'status_class'].includes(column);
      const marker = column === 'outcome' && [null, 'unreported'].includes(row[column]) && [null, 'unreported'].includes(v);
      jobs.push({ what: `row ${row.chain_seq} (${row.environment}) ${column} = ${show(v)}`, seen: seen && !marker, doc });
    }
  }
});
// A row from before the chain has no hash, so most of its values cannot be
// checked. Its form can, and that it neither reports nor claims a position.
const older = json('summary-audit-export-legacy.json');
for (const column of Object.keys(older.rows[0])) {
  for (const v of others(older.rows[0][column], column)) {
    const doc = structuredClone(older);
    put(doc.rows[0], column, v);
    const form = column !== 'metadata' ? v === REMOVED || !(v === null || typeof v === 'string') : v === REMOVED;
    const seen = form || ['id', 'app_id', 'chain_seq', 'prev_hash', 'row_hash', 'chain_input', 'outcome_for', 'status_class'].includes(column)
      || (column === 'outcome' && v !== 'unreported') || (column === 'status' && v === 'outcome_reported');
    // Another id of the right form is another row, and nothing says which it was.
    const otherId = column === 'id' && typeof v === 'string' && /^[0-9a-f-]{36}$/.test(v);
    jobs.push({ what: `row from before the chain, ${column} = ${show(v)}`, seen: seen && !otherId, doc });
  }
}
// Not in any export: when the file was made and signed, the wording of its
// limits, and the number of rows without a hash (printed as not checked).
const UNSEEN = [/^made_at$/, /^iat$/, /^limits(\.|$)/, /^records\.unchained_rows$/];
(function walk(node, at) {
  for (const key of Object.keys(node)) {
    const where = [...at, key];
    for (const v of others(node[key], key)) {
      const changed = structuredClone(claims);
      put(where.slice(0, -1).reduce((o, k) => o[k], changed), key, v);
      const seen = !UNSEEN.some((u) => u.test(where.join('.')));
      jobs.push({ what: `claim ${where.join('.')} = ${show(v)}`, seen, claims: changed });
      const form = v === REMOVED || (typeof v === 'object' && v !== null) || (key === 'chain_seq' && v < 1);
      if (form && (seen || !['limits', 'iat', 'made_at'].includes(where[0]))) jobs.push({ what: `claim ${where.join('.')} = ${show(v)}, no export`, seen: true, claims: changed, alone: true });
    }
    if (node[key] && typeof node[key] === 'object') walk(node[key], where);
  }
})(claims, []);

const base = path.join(dir, 'valid.jwt');
fs.writeFileSync(base, sign(claims));
function run(job, n) {
  const file = path.join(dir, `${n}`);
  fs.writeFileSync(file, job.doc ? JSON.stringify(job.doc) : sign(job.claims));
  const args = job.doc ? [base, '--public-key', pem, '--audit', file]
    : job.alone ? [file, '--public-key', pem] : [file, '--public-key', pem, '--audit', fixture('summary-audit-export-both-environments.json'), '--ledger', fixture('summary-ledger.json')];
  return new Promise((resolve) => {
    execFile(process.execPath, [VERIFIER, ...args], (error, stdout, stderr) => {
      fs.unlinkSync(file);
      // A crash also ends with 1; a refusal says why.
      const crashed = !/^(PASS|FAIL): /m.test(stdout) && error?.code !== 2;
      resolve({ ...job, code: error ? error.code : 0, crashed, out: stdout + stderr });
    });
  });
}
const wrong = [];
let failed = 0;
let next = 0;
const unchanged = await run({ what: 'nothing changed', claims }, 'unchanged');
if (unchanged.code !== 0) wrong.push(unchanged);
await Promise.all(Array.from({ length: Math.max(4, os.availableParallelism?.() ?? 4) }, async () => {
  while (next < jobs.length) {
    const n = next++;
    const r = await run(jobs[n], n);
    if (r.code !== 0) failed++;
    const named = !r.doc || r.code === 2 || /^ {2}- audit: (row |\S+ holds a row of app )/m.test(r.out);
    if (r.crashed || (r.seen && (r.code === 0 || !named))) wrong.push(r);
  }
}));
for (const r of wrong) console.log(`${r.crashed ? 'CRASHED' : 'NOT SEEN'}: ${r.what}${r.crashed ? `\n${r.out}` : ''}`);
console.log(`${jobs.length} changes: ${failed} refused, ${jobs.length - failed} passed, ${wrong.length} wrongly`);
process.exit(wrong.length ? 1 : 0);
