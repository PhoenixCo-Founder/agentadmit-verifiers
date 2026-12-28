#!/usr/bin/env node
/**
 * The same for the receipt as sweep-revocation-summary.mjs for the summary:
 * every field of a single and of a bulk answer, every claim (signed again with
 * a throwaway key) and every column of the revoke's own row is changed, one at
 * a time. Each change must fail; what cannot be seen is listed with the reason.
 *
 *   node fixtures/sweep-revocation-receipt.mjs
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const VERIFIER = path.join(here, '..', 'verify-revocation-receipt.mjs');
const json = (name) => JSON.parse(fs.readFileSync(path.join(here, name), 'utf8'));
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'receipt-sweep-'));
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = path.join(dir, 'key.pem');
fs.writeFileSync(pem, publicKey.export({ type: 'spki', format: 'pem' }));
const parts = (jws) => jws.split('.').slice(0, 2).map((p) => JSON.parse(Buffer.from(p, 'base64url')));
function sign(header, claims) {
  const input = [header, claims].map((v) => Buffer.from(JSON.stringify(v)).toString('base64url')).join('.');
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), privateKey).toString('base64url')}`;
}

const REMOVED = Symbol('removed');
const others = (value) => {
  const near = typeof value === 'string' ? [`${value}x`, '', value.replace(/\d(?=\D*$)/, (d) => (Number(d) + 1) % 10)]
    : typeof value === 'number' ? [value + 1, value - 1, String(value)] : typeof value === 'boolean' ? [!value] : ['x', 0];
  return [REMOVED, null, [value], {}, ...near].filter((v) => v === REMOVED || JSON.stringify(v) !== JSON.stringify(value));
};
const show = (v) => (v === REMOVED ? 'removed' : JSON.stringify(v).slice(0, 60));
const jobs = [];
/** One job for every other value of every place in `doc`. */
function each(name, doc, unseen, job) {
  (function walk(node, at) {
    for (const key of Object.keys(node)) {
      const where = [...at, key];
      for (const v of others(node[key])) {
        const changed = structuredClone(doc);
        const parent = where.slice(0, -1).reduce((o, k) => o[k], changed);
        if (v !== REMOVED) parent[key] = v; else if (Array.isArray(parent)) parent.splice(key, 1); else delete parent[key];
        jobs.push({ what: `${name} ${where.join('.')} = ${show(v)}`, seen: !unseen(where.join('.'), v), ...job(changed) });
      }
      if (node[key] && typeof node[key] === 'object') walk(node[key], where);
    }
  })(doc, []);
}

const ledger = json('revocation-ledger.json');
const bulk = json('revocation-answer-bulk.json');
bulk.revocation_receipts = bulk.revocation_receipts.map((r) => ({ ...r, revocation_receipt: sign(...parts(r.revocation_receipt)) }));
const [header, claims] = parts(bulk.revocation_receipts[0].revocation_receipt);
const receipt = bulk.revocation_receipts[0].revocation_receipt;
const single = { ok: true, connection_id: claims.connection_id, revoked_at: claims.revoked_at, tokens_revoked: true, revocation_receipt: receipt };
const partial = { ...bulk, revocation_receipts: [bulk.revocation_receipts[0], json('revocation-answer-bulk-partial.json').revocation_receipts[1]] };

// Said by the answer alone and signed by nobody; the receipt carries the time.
const beside = (where) => /^(ok|revoked_at|tokens_revoked)(\.|$)/.test(where);
// Without its connection_id a single answer still carries a whole receipt.
each('single answer', single, (w, v) => beside(w) || (w === 'connection_id' && v === REMOVED), (doc) => ({ input: doc }));
each('bulk answer', bulk, beside, (doc) => ({ input: doc }));
each('partial bulk answer', partial, beside, (doc) => ({ input: doc }));
// Not on the row: when the revoke took effect by the connection's own record
// (the row is stored after it), when the receipt was signed, and whether the
// agent had already exchanged its token. Another number, time or yes/no there
// has the right form; anything else must fail.
const FREE = { revoked_at: (v) => typeof v === 'string' && /^2026-12-15T21:00:00\.00\dZ$/.test(v), iat: (v) => typeof v === 'number', pending_exchange: (v) => typeof v === 'boolean' };
each('claim', claims, (w, v) => !!FREE[w]?.(v), (doc) => ({ input: sign(header, doc) }));
// Written out by hand, not asked of the date parser the verifier uses.
for (const [at, exists] of [['2026-02-30T12:00:10.000Z', false], ['2027-02-29T12:00:10.000Z', false], ['2026-04-31T12:00:10.000Z', false], ['2026-12-15T24:00:00.000Z', false], ['2026-12-15T21:60:00.000Z', false],
  ['2026-12-15', false], ['December 15, 2026', false], ['2028-02-29T12:00:10.000Z', true], ['2026-12-15T21:00:00.123456Z', true]]) {
  jobs.push({ what: `claim revoked_at = ${at}`, seen: !exists, right: exists, input: sign(header, { ...claims, revoked_at: at }) });
}
each('header', header, () => false, (doc) => ({ input: sign(doc, claims), keys: true }));
// The verifier reads the hashed text, so a readable copy beside it that says
// something else is told in a note or not at all; id, hash and text count.
const COUNTS = new Set(['id', 'row_hash', 'chain_input']);
each('row', ledger.events[0], (w) => !COUNTS.has(w.split('.')[0]), (doc) => ({ input: receipt, ledger: { ...ledger, events: [doc, ...ledger.events.slice(1)] } }));

const jwk = publicKey.export({ format: 'jwk' });
const keySet = path.join(dir, 'keys.json');
fs.writeFileSync(keySet, JSON.stringify({ app_id: claims.app_id, keys: [{ kid: header.kid, kty: 'RSA', n: jwk.n, e: jwk.e }] }));
function run(job, n) {
  const file = path.join(dir, `${n}`);
  const trail = path.join(dir, `${n}-ledger`);
  fs.writeFileSync(file, typeof job.input === 'string' ? job.input : JSON.stringify(job.input));
  fs.writeFileSync(trail, JSON.stringify(job.ledger ?? ledger));
  return new Promise((resolve) => {
    execFile(process.execPath, [VERIFIER, file, ...(job.keys ? ['--keys', keySet] : ['--public-key', pem]), '--ledger', trail], (error, stdout, stderr) => {
      for (const f of [file, trail]) fs.unlinkSync(f);
      const crashed = !/^(PASS|FAIL): /m.test(stdout) && error?.code !== 2;
      resolve({ ...job, code: error ? error.code : 0, crashed, out: stdout + stderr });
    });
  });
}
const wrong = [];
for (const input of [receipt, single, bulk, partial]) {
  const r = await run({ what: 'nothing changed', input, keys: true }, 'unchanged');
  if (r.code !== 0) wrong.push({ ...r, crashed: true });
}
let failed = 0;
let next = 0;
await Promise.all(Array.from({ length: Math.max(4, os.availableParallelism?.() ?? 4) }, async () => {
  while (next < jobs.length) {
    const n = next++;
    const r = await run(jobs[n], n);
    if (r.code !== 0) failed++;
    if (r.crashed || (r.seen && r.code === 0) || (r.right && r.code !== 0)) wrong.push(r);
  }
}));
for (const r of wrong) console.log(`${r.crashed ? 'CRASHED or a right one refused' : 'NOT SEEN'}: ${r.what}${r.crashed ? `\n${r.out}` : ''}`);
console.log(`${jobs.length} changes: ${failed} refused, ${jobs.length - failed} passed, ${wrong.length} wrongly`);
process.exit(wrong.length ? 1 : 0);
