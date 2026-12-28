#!/usr/bin/env node
/**
 * Right files must pass. Makes small random histories (chains that start at
 * position 1, rows deleted by retention, revokes dated by either clock, lists
 * cut short, a second environment, rows stored after the file was made), works
 * out the summary of each from the plain rows, and runs the verifier without an
 * export and with one. Then one in-flight or refused check is taken out of the
 * file, its counts made to fit, and the export must show it. An export filtered
 * to the connection must pass too, and not as the whole one; so must one with
 * some other rows left out, and there a wrong held_from must show beside the
 * chain's first row. The seeds are
 * fixed, so a failure can be run again.
 *
 *   node fixtures/random-revocation-summary.mjs [histories]
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VERIFIER = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'verify-revocation-summary.mjs');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'summary-random-'));
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = path.join(dir, 'key.pem');
fs.writeFileSync(pem, publicKey.export({ type: 'spki', format: 'pem' }));
const b64u = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
function sign(claims) {
  const input = `${b64u({ alg: 'RS256', kid: 'k1', typ: 'agentadmit-revocation-summary+jwt' })}.${b64u(claims)}`;
  return `${input}.${crypto.sign('RSA-SHA256', Buffer.from(input), privateKey).toString('base64url')}`;
}
/** A small fixed-seed generator (mulberry32): the same numbers on every run. */
function numbers(seed) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const APP = 'app_random';
const MINE = 'conn_random0001';
const REFUSALS = ['token_revoked', 'scope_denied', 'token_expired'];
const stamp = (tick) => `2026-12-27T12:00:00.${String(tick).padStart(6, '0')}Z`;

/** One chain, from its first row on. */
function chain(random, environment, length) {
  const pick = (list) => list[Math.floor(random() * list.length)];
  const rows = [];
  let tick = 100;
  let prev = null;
  for (let seq = 1; seq <= length; seq++) {
    tick += random() < 0.25 ? 0 : 1 + Math.floor(random() * 40); // rows of the very same time too
    const open = rows.filter((r) => r.status === 'success' && !rows.some((o) => o.outcome_for === r.id));
    const source = random() < 0.4 && open.length ? pick(open) : null;
    const connection_id = source ? source.connection_id : random() < 0.75 ? MINE : 'conn_random0002';
    const status = source ? 'outcome_reported' : pick(['success', 'success', 'success', ...REFUSALS, 'brand_new']);
    const id = `${environment === 'live' ? 'a' : 'b'}0000000-0000-4000-8000-${String(seq).padStart(12, '0')}`;
    const columns = {
      id, chain_seq: seq, app_id: APP, app_user_id: pick(['user', 'user\nwith a break']), connection_id, scope_used: source ? source.scope_used : pick(['notes:write', 'notes:read', null]),
      endpoint: null, method: 'POST', agent_label: null, purpose: null, user_intent: pick([null, 'two\nlines']), status, jti: `jti_${seq}`, granted_event_id: null, environment,
    };
    const metadata = source ? { outcome: pick(['executed', 'failed', 'unknown']), outcome_for: source.id, status_class: null } : null;
    const chain_input = ['v1', ...Object.values(columns).map((v) => v ?? ''), metadata ? JSON.stringify(metadata) : '', stamp(tick), prev ?? ''].join('\n');
    const row_hash = crypto.createHash('sha256').update(chain_input).digest('hex');
    rows.push({ ...columns, metadata, timestamp: stamp(tick).replace('Z', '+00:00'), prev_hash: prev, row_hash, chain_input,
      outcome: metadata?.outcome ?? null, outcome_for: source?.id ?? null, status_class: null, tick });
    prev = row_hash;
  }
  return rows;
}

function history(seed) {
  const random = numbers(seed);
  const upTo = (n) => Math.floor(random() * (n + 1));
  const every = chain(random, 'live', upTo(14));
  const made = every.slice(0, every.length - upTo(Math.min(3, every.length)));
  // Retention deletes by time, so rows of one time go together.
  const cutAt = random() < 0.4 ? made[upTo(made.length)]?.tick ?? Infinity : 0;
  const held = made.filter((r) => r.tick >= cutAt);
  const end = 140 + 21 * every.length;
  const revoked = 100 + upTo(end - 100);
  const database = random() < 0.6;
  const trail = random() < 0.2 ? null : Math.max(1, revoked + upTo(80) - (database ? 0 : 30));
  const [lo, hi] = database || trail === null ? [revoked, revoked] : [Math.min(revoked, trail), trail];
  const limit = 1 + upTo(3);

  const ref = (r) => ({ row_id: r.id, chain_seq: r.chain_seq, row_hash: r.row_hash, at: stamp(r.tick) });
  const mine = held.filter((r) => r.connection_id === MINE);
  const reportOn = (r) => mine.find((o) => o.outcome_for === r.id);
  const entry = (r) => {
    const o = reportOn(r);
    return { ...ref(r), scope: r.scope_used, outcome: o ? { reported: o.outcome, reported_at: stamp(o.tick), row_id: o.id, chain_seq: o.chain_seq, row_hash: o.row_hash } : null };
  };
  const list = (found, extra, most = limit) => ({ count: found.length, listed: Math.min(most, found.length), rows: found.slice(0, most).map(entry), ...extra });
  const allowed = mine.filter((r) => r.status === 'success');
  const none = allowed.length > 0 && !allowed.some(reportOn);
  const before = allowed.filter((r) => r.tick < lo).reverse();
  const between = allowed.filter((r) => r.tick >= lo && r.tick < hi);
  const after = allowed.filter((r) => r.tick >= hi);
  const open = (rows) => rows.filter((r) => !reportOn(r));
  const rest = mine.filter((r) => !['success', 'outcome_reported'].includes(r.status));
  const refused = (rows) => {
    const by_reason = REFUSALS.map((reason) => [reason, rows.filter((r) => r.status === reason)]).filter(([, g]) => g.length)
      .map(([reason, g]) => ({ reason, count: g.length, first: ref(g[0]), last: ref(g.at(-1)) }));
    return { count: rows.filter((r) => r.status !== 'brand_new').length, by_reason };
  };
  const late = rest.filter((r) => r.tick >= hi);
  const unclear = rest.filter((r) => r.tick >= lo && r.tick < hi);
  const head = made.at(-1);
  const claims = {
    type: 'agentadmit.revocation_summary.v1', iss: 'https://agentadmit.com', app_id: APP, connection_id: MINE, environment: 'live', made_at: stamp(900000),
    revoke: { revoked_at: stamp(revoked), revoked_by: 'app_api_key', clock: database ? 'database' : 'application', trail_row: trail === null ? null : { row_id: 'c0000000-0000-4000-8000-000000000001', row_hash: null, at: stamp(trail) }, pending_exchange: false },
    records: {
      chain_head: head ? { row_id: head.id, chain_seq: head.chain_seq, row_hash: head.row_hash } : null,
      held_from: held.length ? stamp(held[0].tick) : null, held_from_is_chain_start: held.length ? held[0].chain_seq === 1 : null, unchained_rows: 0,
      reports_without_check: mine.filter((r) => r.status === 'outcome_reported' && !mine.some((c) => c.id === r.outcome_for)).length,
    },
    allowed: {
      outcomes_reported: Object.fromEntries(['executed', 'failed', 'unknown'].map((o) => [o, allowed.filter((r) => reportOn(r)?.outcome === o).length])),
      before: {
        count: before.length, last: before.length ? entry(before[0]) : null,
        reported_after_revoke: list(before.filter((r) => reportOn(r)?.tick >= hi)),
        reported_order_not_known: before.filter((r) => reportOn(r)?.tick >= lo && reportOn(r).tick < hi).length,
        unresolved: list(open(before).filter((r) => r.scope_used), { named_no_scope: open(before).filter((r) => !r.scope_used).length, not_listed_because: none ? 'app_reported_no_outcomes' : null }, none ? 0 : limit),
      },
      order_not_known: list(between, { unresolved: open(between).length }),
      at_or_after: list(after, { unresolved: open(after).length }),
    },
    refused_after: refused(late), refused_order_not_known: refused(unclear),
    other_rows_after: late.filter((r) => r.status === 'brand_new').length, other_rows_order_not_known: unclear.filter((r) => r.status === 'brand_new').length,
    limits: ['Synthetic.'], iat: 1798372815,
  };
  const plain = ({ tick: _tick, ...r }) => r;
  const first = held[0]?.chain_seq ?? (made.length + 1);
  const rows = [...chain(random, 'test', upTo(3)), ...every.filter((r) => r.chain_seq >= first)].map(plain);

  // The same file one row short, every count made to fit.
  let short = null;
  if (after.length || late.some((r) => r.status === 'brand_new')) {
    short = structuredClone(claims);
    if (late.some((r) => r.status === 'brand_new')) short.other_rows_after--;
    else {
      const gone = after.at(-1);
      const o = reportOn(gone);
      if (o) short.allowed.outcomes_reported[o.outcome]--;
      short.allowed.at_or_after = list(after.slice(0, -1), { unresolved: open(after.slice(0, -1)).length });
      const left = Object.values(short.allowed.outcomes_reported).some(Boolean);
      if (!left && !none) short = null; // the lists would change shape too
    }
  }
  return { claims, short, exported: { format_version: 2, app_id: APP, rows }, held: held.length, rowsHeld: held.map((r) => r.id) };
}

/** Only rows of the very same time as the first one given are gone, and the
 * file does not say the chain is held from its first row: the one case the
 * verifier cannot tell apart, and names in a note. */
function sameTimeStart(all, given, ids) {
  const missing = all.filter((r) => ids.includes(r.id) && !given.includes(r));
  return missing.every((r) => r.timestamp === given.find((g) => ids.includes(g.id)).timestamp && r.chain_seq < given.find((g) => ids.includes(g.id)).chain_seq);
}

const total = Number(process.argv[2] ?? 400);
const wrong = [];
let runs = 0;
let next = 1;
function run(name, claims, exported) {
  const file = path.join(dir, `${name}.jwt`);
  const audit = path.join(dir, `${name}.json`);
  fs.writeFileSync(file, sign(claims));
  if (exported) fs.writeFileSync(audit, JSON.stringify(exported));
  runs++;
  return new Promise((resolve) => {
    execFile(process.execPath, [VERIFIER, file, '--public-key', pem, ...(exported ? ['--audit', audit] : [])], (error, stdout, stderr) => {
      resolve({ code: error ? error.code : 0, out: stdout + stderr });
    });
  });
}
await Promise.all(Array.from({ length: Math.max(4, os.availableParallelism?.() ?? 4) }, async () => {
  while (next <= total) {
    const seed = next++;
    const { claims, short, exported, held, rowsHeld } = history(seed);
    const alone = await run(`${seed}-alone`, claims);
    if (alone.code !== 0) wrong.push(`seed ${seed}, no export: a right file fails\n${alone.out}`);
    const whole = await run(`${seed}-whole`, claims, exported);
    if (whole.code !== 0 || (held && !whole.out.includes('every count and listed row of the audit chain matched'))) wrong.push(`seed ${seed}, whole export: a right file fails\n${whole.out}`);
    // Rows held and no word on the chain's start, or such a word and no row held: no form of the file, export or not.
    const unpaired = await run(`${seed}-unpaired`, { ...claims, records: { ...claims.records, held_from_is_chain_start: claims.records.held_from === null ? true : null } });
    if (unpaired.code !== 1 || !unpaired.out.includes('claim records is not in the v1 form')) wrong.push(`seed ${seed}: held_from and its flag do not go together, and it is not told\n${unpaired.out}`);
    // Filtered to the connection: still right, and told as a part when a held row is gone.
    const own = { ...exported, rows: exported.rows.filter((r) => r.connection_id === MINE) };
    const gone = rowsHeld.some((id) => !own.rows.some((r) => r.id === id));
    if (own.rows.some((r) => rowsHeld.includes(r.id))) {
      const part = await run(`${seed}-own`, claims, own);
      if (part.code !== 0 || (gone && !sameTimeStart(exported.rows, own.rows, rowsHeld) && part.out.includes('every count and listed row'))) wrong.push(`seed ${seed}, filtered export: a right file fails or a part passes as the whole\n${part.out}`);
    }
    // Some rows of the other connection gone: still right. Then held_from is
    // told wrong, and the chain's first row, when it is given, must show it.
    const random = numbers(seed + 100000);
    const some = { ...exported, rows: exported.rows.filter((r) => r.connection_id === MINE || random() < 0.5) };
    if (some.rows.some((r) => rowsHeld.includes(r.id))) {
      const part = await run(`${seed}-some`, claims, some);
      if (part.code !== 0) wrong.push(`seed ${seed}, some rows left out: a right file fails\n${part.out}`);
      if (some.rows.some((r) => rowsHeld.includes(r.id) && r.prev_hash === null)) {
        for (const records of [{ held_from: stamp(99), held_from_is_chain_start: false }, { held_from: stamp(99) }, { held_from_is_chain_start: false }]) {
          const told = await run(`${seed}-told`, { ...claims, records: { ...claims.records, ...records } }, some);
          if (told.code !== 1) wrong.push(`seed ${seed}: ${JSON.stringify(records)} passes beside the chain's first row\n${told.out}`);
        }
      }
    }
    if (short) {
      const less = await run(`${seed}-short`, short, exported);
      if (less.code !== 1 || !less.out.includes('  - audit: ')) wrong.push(`seed ${seed}: a file one row short passes\n${less.out}`);
    }
  }
}));
for (const w of wrong.slice(0, 5)) console.log(w);
console.log(`${total} histories, ${runs} runs: ${wrong.length} wrong`);
process.exit(wrong.length ? 1 : 0);
