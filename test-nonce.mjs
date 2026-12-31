#!/usr/bin/env node
/**
 * Every kind of commitment, with its nonce changed one way at a time. Each
 * case is validly signed, so a refusal can only come from the check named.
 *
 *   node test-nonce.mjs
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { commitments, exportOf, passkey } from './fixtures/generate-nonce.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nonce-'));
const { sign } = passkey();
const all = commitments();
let failed = 0;
let count = 0;

/** null = the record passes; else the one check that must fail. `says` is a
 *  piece of the output that must be there, `lacks` one that must not. */
function run(name, commitment, failing, { says = '', lacks = null } = {}) {
  count += 1;
  const file = path.join(dir, 'case.json');
  fs.writeFileSync(file, JSON.stringify(exportOf([sign(JSON.stringify(commitment))])));
  const out = spawnSync(process.execPath, ['verify-consent-evidence.mjs', file], { encoding: 'utf8' });
  const fails = out.stdout.split('\n').filter((l) => l.startsWith('FAIL'));
  const told = out.stdout.includes(says) && (lacks === null || !out.stdout.includes(lacks));
  const ok = told && (failing === null
    ? out.status === 0 && fails.length === 0
    : out.status === 1 && fails.length > 0 && fails.every((l) => l.startsWith(`FAIL  ${failing}`)));
  if (!ok) { failed += 1; console.log(`not ok  ${name}\n${out.stdout}${out.stderr}`); }
}

const NONCE = 'nonce matches the commitment version';
const SHAPE = 'action commitment shape matches its version';
const without = ({ nonce, ...rest }) => rest;
for (const [name, c] of Object.entries(all)) {
  const old = name === 'grant' ? 6 : name === 'action_money' ? 2 : 1;
  run(`${name}: as written`, c, null);
  run(`${name}: the version before, no nonce`, { ...without(c), v: old }, null);
  run(`${name}: no nonce`, without(c), NONCE);
  run(`${name}: the version before with a nonce`, { ...c, v: old }, NONCE);
  for (const [what, nonce] of Object.entries({
    null: null, empty: '', short: c.nonce.slice(2), long: `${c.nonce}00`, 'upper case': 'AB'.repeat(32),
    base64url: Buffer.from(c.nonce, 'hex').toString('base64url'), number: 7, 'line break after it': `${c.nonce}\n`,
  })) run(`${name}: nonce ${what}`, { ...c, nonce }, NONCE);
  if (!name.startsWith('action')) for (const v of ['2', null, 0, 1.5]) run(`${name}: version ${JSON.stringify(v)}`, { ...c, v }, NONCE);
}
run('action v3 with an amount', { ...all.action_money, v: 3 }, SHAPE);
run('action v4 without an amount', { ...all.action, v: 4 }, SHAPE);
{ const { payee, ...rest } = all.action_money; run('action v4 without the payee key', rest, SHAPE); }
const SIGNED = 'amount, currency and payee signed as the app reported them: amount="50.00" currency="USD" payee=null';
run('action v4: the amount is printed as signed', all.action_money, null, { says: SIGNED });
run('action v4 with a bad nonce: the amount is printed as not proven', { ...all.action_money, nonce: 'x' }, NONCE, { says: 'INFO  amount, currency and payee as recorded, NOT proven signed (a check failed or the record carries no assertion signature): amount="50.00" currency="USD" payee=null', lacks: SIGNED });
for (const kind of [['action_confirmation'], null, 7]) run(`kind ${JSON.stringify(kind)}`, { ...all.action, v: 5, kind }, 'kind is a string');
run('action v5, not a version of this format', { ...all.action, v: 5 }, SHAPE);
fs.rmSync(dir, { recursive: true, force: true });
console.log(failed ? `${failed} of ${count} nonce cases failed` : `${count} nonce cases passed`);
process.exit(failed ? 1 : 0);
