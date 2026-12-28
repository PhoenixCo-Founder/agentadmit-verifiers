#!/usr/bin/env node
/**
 * verify-revocation-summary.mjs — offline verifier for AgentAdmit signed
 * revocation summaries. Plain Node.js crypto, no dependencies, no network.
 *
 * A revocation summary is a signed file, made on request, of what one app's
 * check records show around the revoke of one connection: the last allowed
 * check before it, the allowed checks under way when it landed, what the app
 * reported about them, the allowed checks nobody reported on, and the checks
 * refused since (FORMATS.md section 8).
 *
 * Usage:
 *   node verify-revocation-summary.mjs <summary> (--public-key key.pem | --keys signing-keys.json)
 *        [--audit audit-export.json ...] [--ledger consent-export.json]
 *        [--expect '<json>'] [--issuer https://agentadmit.com]
 *
 * <summary> may be (use - for stdin):
 *   - the compact summary itself (the .jwt file the dashboard saves)
 *   - the answer of GET /api/v1/connections/{connection_id}/revocation-summary
 *
 * --keys takes the body of GET /api/v1/apps/{app_id}/signing-keys (public,
 * no sign-in); --public-key takes one RSA public key in PEM form instead.
 *
 * --audit takes the body of GET /api/v1/audit/export (JSON; give the flag
 * once per page). The verifier then sorts this connection's rows into the
 * file's groups again, from the hashed chain_input of each row, and compares
 * every count and every listed row. A file that claims fewer checks than the
 * export holds fails, and so does one that claims more. Rows stored after the
 * chain head the file names are left out: the file could not know them. Rows
 * from before the audit chain carry no hash, so their count is shown, never
 * called matched.
 *
 * --ledger takes the body of GET /api/v1/consent/export and compares the
 * revoke's own row (time, who revoked, connection) with the file.
 *
 * --expect binds the file to what you already know. Every key must equal the
 * same top-level claim.
 *
 * Ceiling, stated plainly: a pass proves the app's signing key signed this
 * account of the records, and (with --audit) that the export agrees with it.
 * It does not prove the agent stopped. A row records one decision at this one
 * app, not that its answer reached the app, and a check made again after a
 * lost answer can leave more than one row; an outcome is what the app reported.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

const TYP = 'agentadmit-revocation-summary+jwt';
const TYPE = 'agentadmit.revocation_summary.v1';
const REVOKED_BY = ['app_api_key', 'owner_dashboard', 'user_at_consent_page', 'kill_switch', 'not_recorded'];
const OUTCOMES = ['executed', 'failed', 'unknown'];
const ALLOWED = ['success', 'test'];
/** The export versions this script understands (FORMATS.md). */
const AUDIT_FORMAT = 2;
const CONSENT_FORMAT = 1;
/** The statuses that are refusals in v1 (FORMATS.md section 8). Held here, not
 * taken from the file: a file that files a refusal under "other" must fail. */
const REFUSED = ['token_expired', 'token_revoked', 'connection_revoked', 'connection_expired', 'environment_mismatch',
  'confirmation_replayed', 'consent_unavailable', 'consent_denied', 'scope_denied',
  'confirmation_policy_unavailable', 'confirmation_required', 'confirmation_declined', 'bound_exceeded'];

// ---- arguments ----
const usage = 'usage: node verify-revocation-summary.mjs <summary|-> (--public-key key.pem | --keys signing-keys.json) [--audit audit-export.json ...] [--ledger consent-export.json] [--expect json] [--issuer url]';
/** One printed line stays one line: a text from the input could hold a line
 * break and read as another result. */
const oneLine = (text) => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const say = (line) => console.log(oneLine(line));
/** The input or an argument cannot be used: nothing was verified. */
function unusable(message) { console.error(oneLine(message)); process.exit(2); }
function misused(message) { console.error(`${oneLine(message)}\n${usage}`); process.exit(2); }
const opts = { '--audit': [] };
let src = null;
for (let args = process.argv.slice(2), i = 0; i < args.length; i++) {
  const a = args[i];
  if (['--public-key', '--keys', '--ledger', '--expect', '--issuer', '--audit'].includes(a)) {
    const value = args[++i];
    if (!value) misused(`${a} needs a value`); // an empty one would skip the check asked for
    if (a === '--audit') opts[a].push(value);
    else if (opts[a] !== undefined) misused(`${a} is given twice`); // one of the two would be skipped
    else opts[a] = value;
  } else if (a.startsWith('--') || src !== null) misused(`unexpected argument ${a}`);
  else src = a;
}
if (!src || !opts['--public-key'] === !opts['--keys']) unusable(usage); // one source for the key, not two
function readJson(file, what, parse = JSON.parse) {
  try { return parse(fs.readFileSync(file, 'utf8')); } catch (e) { return unusable(`${what}: ${file} is not readable JSON (${e.message})`); }
}

const fails = [];
const notes = [];
/** What "before" and "at or after" are measured from; set with the line below. */
let since = 'the revoke';
let until = 'the revoke';
const check = (ok, message) => { if (!ok) fails.push(message); return !!ok; };
function noteVersion(what, doc, supported) {
  const v = doc?.format_version;
  if (v === undefined) return;
  if (!Number.isSafeInteger(v) || v < 1) unusable(`${what}: format_version is not a version number`);
  notes.push(`${what}: export format_version ${v}${v > supported ? ` is newer than this verifier supports (${supported}); update the verifier` : ''}`);
}
const sha256hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function finish(claims, checked) {
  const label = claims?.connection_id ?? 'summary';
  for (const n of notes) say(`note: ${label}: ${n}`);
  if (fails.length) {
    say(`FAIL: ${label}`);
    for (const f of fails) say(`  - ${f}`);
  } else {
    const { before, order_not_known: unknown, at_or_after: late } = claims.allowed;
    say(`PASS: ${label}: signed summary for app ${claims.app_id} (${claims.environment}), made ${claims.made_at}; ${checked}`);
    say(`  revoked at ${claims.revoke.revoked_at}, by ${claims.revoke.revoked_by}${claims.revoke.pending_exchange ? ', before the agent exchanged its one-time token' : ''}`);
    say(`  allowed checks before ${until}: ${before.count}${before.last ? `, the last at ${before.last.at}` : ''}`);
    say(`    outcome reported by the app at or after ${since}: ${before.reported_after_revoke.count}${before.reported_order_not_known ? `, and ${before.reported_order_not_known} whose report has no known order to it` : ''}`);
    say(`    unresolved (no outcome reported): ${before.unresolved.count}, and ${before.unresolved.named_no_scope} more that named no scope`);
    if (unknown.count) say(`  allowed checks whose order to the revoke is not known: ${unknown.count}, unresolved ${unknown.unresolved}`);
    say(`  allowed checks dated at or after ${since}: ${late.count}, unresolved ${late.unresolved}`);
    say(`  refused checks dated at or after ${since}: ${claims.refused_after.count}${claims.refused_after.by_reason.map((g) => `; ${g.reason} ${g.count}, last at ${g.last.at}`).join('')}`);
    if (claims.refused_order_not_known.count) say(`  refused checks whose order to the revoke is not known: ${claims.refused_order_not_known.count}`);
    if (claims.other_rows_after) say(`  other rows dated at or after ${since}, not classified by the file: ${claims.other_rows_after}`);
    if (claims.other_rows_order_not_known) say(`  other rows whose order to the revoke is not known: ${claims.other_rows_order_not_known}`);
    say('  limits the file states about itself:');
    for (const l of claims.limits) say(`    - ${l}`);
  }
  say('Ceiling: this is a signed account of one app\'s check records around a revoke, not proof the agent stopped. It counts stored rows, one per recorded decision: not calls, and not answers that reached the app. Outcomes are reported by the app.');
  process.exit(fails.length ? 1 : 0);
}

// ---- the file ----
let raw;
try { raw = fs.readFileSync(src === '-' ? 0 : src, 'utf8').trim(); } catch (e) { unusable(`cannot read ${src}: ${e.message}`); }
let answerConnection = null;
if (raw.startsWith('{')) {
  let body;
  try { body = JSON.parse(raw); } catch { unusable('the input is neither a compact JWS nor JSON'); }
  if (typeof body.revocation_summary !== 'string') unusable(`no revocation_summary in the input${typeof body.error === 'string' && body.error ? ` (the service answered ${body.error})` : ''}`);
  if (typeof body.connection_id !== 'string' || !body.connection_id) unusable('the answer names no connection_id');
  answerConnection = body.connection_id;
  raw = body.revocation_summary;
}
/** The bytes of one part of a compact JWS, or an error: Node skips characters
 * that are not base64url, and other readers do not. */
function b64uPart(part) {
  const bytes = Buffer.from(part, 'base64url');
  if (!part || bytes.toString('base64url') !== part) throw new Error('not base64url');
  return bytes;
}
const parts = raw.split('.');
let signature;
let header, claims;
try {
  if (parts.length !== 3) throw new Error();
  header = JSON.parse(b64uPart(parts[0]).toString('utf8'));
  claims = JSON.parse(b64uPart(parts[1]).toString('utf8'));
  signature = b64uPart(parts[2]);
  if (!header || !claims || typeof header !== 'object' || typeof claims !== 'object') throw new Error();
} catch { unusable('not a compact JWS with a JSON header and payload'); }

// ---- signature ----
check(header.alg === 'RS256', `header alg is ${JSON.stringify(header.alg)}, expected "RS256"`);
check(header.typ === TYP, `header typ is ${JSON.stringify(header.typ)}, expected "${TYP}" (an access token, a receipt or another JWT is not a summary)`);
check(typeof header.kid === 'string' && header.kid, 'header has no kid');
let key = null;
if (opts['--public-key']) {
  try { key = crypto.createPublicKey(fs.readFileSync(opts['--public-key'], 'utf8')); } catch (e) { unusable(`--public-key: ${e.message}`); }
} else {
  const set = readJson(opts['--keys'], '--keys');
  const list = Array.isArray(set) ? set : set?.keys;
  if (!Array.isArray(list)) unusable('--keys: expected { keys: [...] } (GET /api/v1/apps/{app_id}/signing-keys)');
  const k = list.find((x) => x?.kid === header.kid);
  try {
    if (k?.kty === 'RSA' && k.n && k.e) key = crypto.createPublicKey({ key: { kty: 'RSA', n: k.n, e: k.e }, format: 'jwk' });
    else if (k?.public_key_pem) key = crypto.createPublicKey(k.public_key_pem);
  } catch (e) { unusable(`--keys: the key with kid ${JSON.stringify(header.kid)} cannot be read (${e.message})`); }
  check(key, `no public key with kid ${JSON.stringify(header.kid)} in --keys (a key in state staged, compromised or destroyed is not listed)`);
  if (set.app_id) check(set.app_id === claims.app_id, `--keys are for app ${set.app_id}, the summary names app ${claims.app_id}`);
}
if (key) {
  check(key.asymmetricKeyType === 'rsa'
    && crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), key, signature),
  'signature does not verify with the app public key');
}
// Nothing in a file nobody signed is worth working through.
if (fails.length) finish(null);

// ---- shape ----
const isStr = (v) => typeof v === 'string' && v !== '';
const isCount = (v) => Number.isInteger(v) && v >= 0;
/** A position in a chain; the first row of a chain has 1. */
const isSeq = (v) => Number.isSafeInteger(v) && v >= 1;
const isUuid = (v) => typeof v === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(v);
/** A row id as the service writes it. Rows are looked up by it, so another
 * spelling of the same id would be another row. */
const isRowId = (v) => isUuid(v) && v === v.toLowerCase();
const isHash = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
/** UTC with microseconds, so that times compare as text; null = not a UTC time.
 * A day or an hour that does not exist is no time (February 30 would parse as
 * March 2, so the parsed time must read the same again). */
function micros(v) {
  const m = typeof v === 'string' && /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/.exec(v);
  if (!m) return null;
  const parsed = new Date(`${m[1]}Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(m[1]) ? `${m[1]}.${(m[2] ?? '').padEnd(6, '0')}Z` : null;
}
const isMicros = (v) => micros(v) !== null && micros(v) === v;
const isRef = (r) => !!r && isRowId(r.row_id) && isSeq(r.chain_seq) && isHash(r.row_hash) && isMicros(r.at);
const isOutcome = (o) => o === null || (!!o && OUTCOMES.includes(o.reported) && isMicros(o.reported_at) && isRowId(o.row_id) && isSeq(o.chain_seq) && isHash(o.row_hash));
const isEntry = (r) => isRef(r) && (r.scope === null || isStr(r.scope)) && isOutcome(r.outcome);
const isList = (g) => !!g && isCount(g.count) && Array.isArray(g.rows) && g.listed === g.rows.length && g.listed <= g.count && g.rows.every(isEntry);

const isRefused = (g) => !!g && isCount(g.count) && Array.isArray(g.by_reason) && g.by_reason.every((r) => isStr(r?.reason) && isCount(r.count) && r.count > 0 && isRef(r.first) && isRef(r.last));

const { revoke, records, allowed, refused_after: refused, refused_order_not_known: refusedUnknown } = claims;
const before = allowed?.before;
const shape = [
  check(claims.type === TYPE, `claim type is ${JSON.stringify(claims.type)}, expected "${TYPE}"`),
  check(claims.iss === (opts['--issuer'] ?? 'https://agentadmit.com'), `claim iss is ${JSON.stringify(claims.iss)}, expected "${opts['--issuer'] ?? 'https://agentadmit.com'}"`),
  check(isStr(claims.app_id) && isStr(claims.connection_id), 'claim app_id or connection_id missing'),
  check(['live', 'test'].includes(claims.environment), `claim environment ${JSON.stringify(claims.environment)} is not live or test`),
  check(isMicros(claims.made_at), 'claim made_at is not a UTC time with microseconds'),
  check(typeof claims.iat === 'number', 'claim iat missing or not a number'),
  check(!!revoke && micros(revoke.revoked_at) && REVOKED_BY.includes(revoke.revoked_by) && ['database', 'application'].includes(revoke.clock) && typeof revoke.pending_exchange === 'boolean', 'claim revoke is not in the v1 form'),
  check(revoke?.trail_row === null || (isRowId(revoke?.trail_row?.row_id) && (revoke.trail_row.row_hash === null || isHash(revoke.trail_row.row_hash)) && isMicros(revoke.trail_row.at)), 'claim revoke.trail_row is not in the v1 form'),
  check(!!records && (records.chain_head === null || isRef({ ...records.chain_head, at: claims.made_at }))
    && (records.held_from === null ? records.held_from_is_chain_start === null : records.chain_head !== null && isMicros(records.held_from) && typeof records.held_from_is_chain_start === 'boolean')
    && isCount(records.unchained_rows) && isCount(records.reports_without_check), 'claim records is not in the v1 form'),
  check(OUTCOMES.every((o) => isCount(allowed?.outcomes_reported?.[o])), 'claim allowed.outcomes_reported is not in the v1 form'),
  check(!!before && isCount(before.count) && (before.last === null || isEntry(before.last)), 'claim allowed.before is not in the v1 form'),
  check(isList(before?.reported_after_revoke), 'claim allowed.before.reported_after_revoke: not a count with its listed rows'),
  check(isCount(before?.reported_order_not_known), 'claim allowed.before.reported_order_not_known is not a count'),
  check(isList(before?.unresolved) && isCount(before.unresolved.named_no_scope) && [null, 'app_reported_no_outcomes'].includes(before.unresolved.not_listed_because), 'claim allowed.before.unresolved: not a count with its listed rows'),
  check(isList(allowed?.order_not_known) && isCount(allowed.order_not_known.unresolved), 'claim allowed.order_not_known: not a count with its listed rows'),
  check(isList(allowed?.at_or_after) && isCount(allowed.at_or_after.unresolved), 'claim allowed.at_or_after: not a count with its listed rows'),
  check(isRefused(refused), 'claim refused_after is not in the v1 form'),
  check(isRefused(refusedUnknown), 'claim refused_order_not_known is not in the v1 form'),
  check(isCount(claims.other_rows_after) && isCount(claims.other_rows_order_not_known), 'claim other_rows_after or other_rows_order_not_known is not a count'),
  check(Array.isArray(claims.limits) && claims.limits.length > 0 && claims.limits.every(isStr), 'the file states no limits'),
];
if (answerConnection !== null) check(answerConnection === claims.connection_id, 'the answer names another connection than the signed file');
if (opts['--expect']) {
  let expected;
  try { expected = JSON.parse(opts['--expect']); } catch { unusable('--expect is not JSON'); }
  if (!expected || typeof expected !== 'object' || Array.isArray(expected) || !Object.keys(expected).length) unusable('--expect must be a JSON object that names at least one claim');
  for (const [k, v] of Object.entries(expected)) {
    check(isDeepStrictEqual(claims[k], v), `--expect ${k}: the summary says ${JSON.stringify(claims[k])}, expected ${JSON.stringify(v)}`);
  }
}
// Everything below reads the claims; a file in another form ends here.
if (shape.includes(false)) finish(claims);

// ---- the line between before and after, by the rule the file states ----
const revokedAt = micros(revoke.revoked_at);
const trailAt = revoke.clock === 'application' ? revoke.trail_row?.at ?? null : null;
const lo = trailAt !== null && trailAt < revokedAt ? trailAt : revokedAt;
const hi = trailAt ?? revokedAt;
// With a revoke dated by another clock the certain side starts at its trail row.
if (trailAt !== null) since = `the revoke's trail row (${trailAt})`;
if (lo !== revokedAt) until = since;
const placeOf = (at) => (at >= hi ? 'at_or_after' : at < lo ? 'before' : 'order_not_known');

// ---- the file agrees with itself ----
const late = allowed.at_or_after;
const unknown = allowed.order_not_known;
const headSeq = records.chain_head?.chain_seq ?? -1;
const reported = OUTCOMES.reduce((n, o) => n + allowed.outcomes_reported[o], 0);
const total = before.count + unknown.count + late.count;
check(reported + before.unresolved.count + before.unresolved.named_no_scope + unknown.unresolved + late.unresolved === total,
  'the counts disagree: reported outcomes plus unresolved checks is not the number of allowed checks');
for (const [name, group] of [['refused_after', refused], ['refused_order_not_known', refusedUnknown]]) {
  check(group.by_reason.reduce((n, g) => n + g.count, 0) === group.count, `${name}.count is not the sum of its reasons`);
  check(new Set(group.by_reason.map((g) => g.reason)).size === group.by_reason.length, `${name} names a reason twice`);
  for (const g of group.by_reason) check(REFUSED.includes(g.reason), `${name}: ${JSON.stringify(g.reason)} is not a refusal in the v1 form`);
}
check((before.last === null) === (before.count === 0), 'before.last does not fit before.count');
check(before.reported_after_revoke.count + before.reported_order_not_known + before.unresolved.count + before.unresolved.named_no_scope <= before.count, 'the parts of allowed.before are more than its count');
check(unknown.unresolved <= unknown.count && late.unresolved <= late.count, 'a group has more unresolved checks than checks');
check(before.unresolved.not_listed_because === null || (reported === 0 && before.unresolved.listed === 0), 'not_listed_because says no outcome was reported, the counts say otherwise');
if (lo === hi) check(unknown.count + before.reported_order_not_known + refusedUnknown.count + claims.other_rows_order_not_known === 0, 'one time divides before from after, yet some rows have no known order');
const claimed = total + refused.count + refusedUnknown.count + claims.other_rows_after + claims.other_rows_order_not_known;
if (records.chain_head === null) check(records.held_from === null, 'the file names no chain head, yet it says rows are held');
if (records.held_from === null) check(claimed + records.reports_without_check === 0, 'the file says no row is held, yet it counts some');
// The check such a report speaks of can be from before the audit chain: then it
// had no position, so no place in the chain has to be left for it.
if (records.reports_without_check) notes.push(`outcome reports whose check is no longer held: ${records.reports_without_check}. Such a check may have been from before the audit chain`);
if (revoke.pending_exchange) check(claimed + records.reports_without_check + records.unchained_rows === 0, 'the grant was cancelled before use, yet the file holds checks or reports on them');

function checkRows(name, rows, { place, order, extra = () => true }) {
  rows.forEach((r, i) => {
    const at = `${name}: row ${r.row_id}`;
    check(placeOf(r.at) === place, `${at} is dated outside its group (${r.at}; before is earlier than ${lo}, after is from ${hi})`);
    check(extra(r), `${at} does not belong in this group`);
    check(r.at >= records.held_from, `${at} is older than the oldest row the file says is held`);
    check(r.chain_seq <= headSeq && (r.outcome === null || (r.outcome.chain_seq <= headSeq && r.outcome.chain_seq > r.chain_seq)), `${at} is outside the chain the file covers`);
    check(r.outcome === null || r.outcome.reported_at >= r.at, `${at}: its outcome is dated before the check`);
    if (i > 0) check(order * (r.chain_seq - rows[i - 1].chain_seq) > 0, `${at} is out of order or listed twice`);
  });
}
const NEAREST_FIRST = -1;
const OLDEST_FIRST = 1;
checkRows('before.last', before.last ? [before.last] : [], { place: 'before', order: NEAREST_FIRST });
checkRows('before.reported_after_revoke', before.reported_after_revoke.rows, { place: 'before', order: NEAREST_FIRST, extra: (r) => r.outcome !== null });
for (const r of before.reported_after_revoke.rows) {
  check(r.outcome === null || r.outcome.reported_at >= hi, `before.reported_after_revoke: row ${r.row_id}: its outcome was reported at ${r.outcome?.reported_at}, the group starts at ${hi}`);
}
checkRows('before.unresolved', before.unresolved.rows, { place: 'before', order: NEAREST_FIRST, extra: (r) => r.outcome === null && r.scope !== null });
checkRows('order_not_known', unknown.rows, { place: 'order_not_known', order: OLDEST_FIRST });
checkRows('at_or_after', late.rows, { place: 'at_or_after', order: OLDEST_FIRST });
for (const r of [...before.reported_after_revoke.rows, ...before.unresolved.rows]) {
  check(r.chain_seq <= before.last?.chain_seq, `before.last is not the last: row ${r.row_id} comes after it`);
}
// One row stands for one thing at one position, wherever the file names it.
const byRow = new Map();
const bySeq = new Map();
function claimRow(r, role) {
  const mine = { role, row_id: r.row_id, chain_seq: r.chain_seq, row_hash: r.row_hash };
  for (const other of [byRow.get(r.row_id), bySeq.get(r.chain_seq)]) {
    if (other && !isDeepStrictEqual(other, mine)) check(false, `row ${r.row_id} at position ${r.chain_seq} is named as ${role}, and row ${other.row_id} at position ${other.chain_seq} as ${other.role}: one of them is wrong`);
  }
  byRow.set(r.row_id, mine);
  bySeq.set(r.chain_seq, mine);
}
const listedChecks = [before.reported_after_revoke, before.unresolved, unknown, late].flatMap((g) => g.rows);
check(new Set(listedChecks.map((r) => r.row_id)).size === listedChecks.length, 'a check is listed twice');
for (const r of before.last ? [before.last, ...listedChecks] : listedChecks) {
  claimRow(r, 'an allowed check');
  if (r.outcome) claimRow(r.outcome, `the outcome of ${r.row_id}`);
  if (r.row_id === before.last?.row_id) check(isDeepStrictEqual(r, before.last), `before.last and the list entry of row ${r.row_id} differ`);
}
// The listed rows fit the totals: a count cannot be smaller than what is listed under it.
const named = new Map([...listedChecks, ...(before.last ? [before.last] : [])].map((r) => [r.row_id, r]));
for (const o of OUTCOMES) {
  const seen = [...named.values()].filter((r) => r.outcome?.reported === o).length;
  check(seen <= allowed.outcomes_reported[o], `outcomes_reported.${o} is ${allowed.outcomes_reported[o]}, yet the file names ${seen} such checks`);
}
for (const [name, g] of [['order_not_known', unknown], ['at_or_after', late]]) {
  const open = g.rows.filter((r) => r.outcome === null).length;
  check(open <= g.unresolved && g.listed - open <= g.count - g.unresolved, `${name}: the listed rows do not fit its ${g.unresolved} unresolved of ${g.count}`);
}
if (before.last) {
  const { scope, outcome } = before.last;
  const [group, held, list] = outcome === null
    ? (scope === null ? ['unresolved.named_no_scope', before.unresolved.named_no_scope] : ['unresolved', before.unresolved.count, before.unresolved.rows])
    : outcome.reported_at >= hi ? ['reported_after_revoke', before.reported_after_revoke.count, before.reported_after_revoke.rows]
      : placeOf(outcome.reported_at) === 'order_not_known' ? ['reported_order_not_known', before.reported_order_not_known]
        : ['count', before.count - before.reported_after_revoke.count - before.reported_order_not_known - before.unresolved.count - before.unresolved.named_no_scope];
  check(held > 0 && (!list?.length || list[0].row_id === before.last.row_id), `before.last belongs under before.${group}, which does not hold it`);
}
for (const [name, group, place] of [['refused_after', refused, 'at_or_after'], ['refused_order_not_known', refusedUnknown, 'order_not_known']]) {
  for (const g of group.by_reason) {
    for (const r of [g.first, g.last]) claimRow(r, `a ${g.reason} refusal in ${name}`);
    check(g.first.at >= records.held_from && g.last.at >= records.held_from, `${name} ${g.reason}: a row is older than the oldest row the file says is held`);
    check(placeOf(g.first.at) === place && placeOf(g.last.at) === place, `${name} ${g.reason}: a row is dated outside its group (before is earlier than ${lo}, after is from ${hi})`);
    check(g.last.chain_seq <= headSeq && (g.count === 1 ? isDeepStrictEqual(g.first, g.last) : g.first.chain_seq < g.last.chain_seq), `${name} ${g.reason}: first and last do not fit the count`);
    check(g.count <= g.last.chain_seq - g.first.chain_seq + 1, `${name} ${g.reason}: ${g.count} rows do not fit between positions ${g.first.chain_seq} and ${g.last.chain_seq}`);
  }
}
if (records.chain_head) {
  const { row_id, chain_seq, row_hash } = records.chain_head;
  const role = (byRow.get(row_id) ?? bySeq.get(chain_seq))?.role;
  if (role) claimRow({ row_id, chain_seq, row_hash }, role);
}
// The ranges below are compared with each other: only for a file that holds up so far.
if (fails.length) finish(claims);
// Every row has a position of its own (they start at 1 and may have gaps). The rows the file only
// counts must find free ones: refusals between the first and last of their
// reason, checks a list leaves out on the far side of its last row, other
// checks from before the revoke ahead of before.last, and all the rest somewhere up to the chain head (which can be one of them: the file
// names it without saying what it is). Ranges can overlap, so every stretch
// from one range's start to another's end is looked at, not each range alone.
{
  const taken = [...bySeq.keys()];
  const ranges = [...refused.by_reason, ...refusedUnknown.by_reason]
    .map((g) => ({ from: g.first.chain_seq + 1, to: g.last.chain_seq - 1, rows: g.count - 2 }));
  if (before.last) {
    const namedBefore = [...named.values()].filter((r) => placeOf(r.at) === 'before').length;
    const tails = [before.reported_after_revoke, before.unresolved].filter((g) => g.listed)
      .map((g) => ({ from: 1, to: g.rows.at(-1).chain_seq - 1, rows: g.count - g.listed }));
    ranges.push(...tails, { from: 1, to: before.last.chain_seq - 1, rows: before.count - namedBefore - tails.reduce((n, g) => n + g.rows, 0) });
  }
  // Here the reports on what is left out come later still, so they need room too.
  for (const g of [unknown, late]) {
    const reportsLeftOut = g.count - g.unresolved - g.rows.filter((r) => r.outcome !== null).length;
    if (g.listed) ranges.push({ from: g.rows.at(-1).chain_seq + 1, to: headSeq, rows: g.count - g.listed + reportsLeftOut });
  }
  const placed = ranges.reduce((n, g) => n + Math.max(0, g.rows), 0);
  ranges.push({ from: 1, to: headSeq, rows: claimed + reported + records.reports_without_check - byRow.size - placed });
  const open = ranges.filter((g) => g.rows > 0);
  for (const from of new Set(open.map((g) => g.from))) {
    for (const to of new Set(open.map((g) => g.to))) {
      const inside = open.filter((g) => g.from >= from && g.to <= to).reduce((n, g) => n + g.rows, 0);
      const free = Math.max(0, to - from + 1 - taken.filter((seq) => seq >= from && seq <= to).length);
      check(inside <= free, `the counts need ${inside} more rows between positions ${from} and ${to}, where ${free} are free`);
    }
  }
}
for (const [name, g] of [['before.reported_after_revoke', before.reported_after_revoke], ['before.unresolved', before.unresolved], ['order_not_known', unknown], ['at_or_after', late]]) {
  if (g.listed < g.count && g !== before.unresolved) notes.push(`${name} lists ${g.listed} of ${g.count} rows; an audit export taken at the same time shows the rest`);
  else if (g.listed < g.count) notes.push(`${name} lists ${g.listed} of ${g.count} rows${g.not_listed_because ? ' (the app reported no outcome for any check)' : '; an audit export taken at the same time shows the rest'}`);
}

// ---- the export agrees with the file ----

/** The columns of a row in export format 2 that hold a text or null. All are
 * there in every row, null ones too. */
const TEXT_COLUMNS = ['app_user_id', 'connection_id', 'scope_used', 'endpoint', 'method', 'agent_label', 'purpose', 'user_intent', 'status', 'jti',
  'granted_event_id', 'environment', 'timestamp', 'prev_hash', 'row_hash', 'chain_input', 'outcome', 'outcome_for', 'status_class'];
function wrongColumn(row) {
  const name = TEXT_COLUMNS.find((c) => row[c] !== null && typeof row[c] !== 'string') ?? (row.metadata === undefined ? 'metadata' : null);
  return name && `the ${name} column is ${row[name] === undefined ? 'missing' : 'neither text nor null'}`;
}

// JSON.parse rounds numbers to 64-bit floating point and keeps the last of two
// equal names, so an edited copy could read as the hashed one. Under this key
// stands the exact value of a number that is not what its rounded form prints.
const EXACT = crypto.randomUUID();
/** Digits and exponent of a number as written: 1.0 and 1 are one value. */
function decimal(text) {
  const [, sign, whole, fraction = '', exponent = '0'] = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  const digits = (whole + fraction).replace(/^0+/, '');
  let end = digits.length;
  while (digits[end - 1] === '0') end--; // a regular expression would start again at every zero
  const short = digits.slice(0, end);
  return short === '' ? '0' : `${sign}${short}e${BigInt(exponent) - BigInt(fraction.length) + BigInt(digits.length - short.length)}`;
}
/** JSON.parse that loses nothing; throws on a name given twice in one object. */
function parseExact(text) {
  JSON.parse(text);
  const open = []; // the names of each open object, null for a list
  let name = false; // whether a string here is a name
  return JSON.parse(text.replace(/"[^"\\]*(?:\\.[^"\\]*)*"|-?\d[\d.eE+-]*|[{}[\],:]/g, (token) => {
    if (token === '{' || token === '[') open.push(token === '{' ? new Set() : null);
    else if (token === '}' || token === ']') open.pop();
    if (/^[{},:[\]]$/.test(token)) { name = (token === '{' || token === ',') && !!open.at(-1); return token; }
    if (token[0] === '"') {
      if (name) {
        const key = JSON.parse(token);
        if (open.at(-1).has(key)) throw new Error('a name stands twice in one object');
        open.at(-1).add(key);
      }
      return token;
    }
    const printed = String(Number(token));
    return Number.isFinite(Number(token)) && decimal(token) === decimal(printed) ? token : `{"${EXACT}":${JSON.stringify(decimal(token))}}`;
  }));
}
/** The exported value is the hashed one: numbers exactly, or as the service
 * sends them, rounded to 64-bit floating point. */
function sameJson(shown, hashed) {
  if (shown === null || hashed === null || typeof shown !== 'object' && typeof hashed !== 'object') return shown === hashed;
  if (typeof hashed === 'object' && EXACT in hashed) {
    return typeof shown === 'number' ? shown === Number(hashed[EXACT]) : typeof shown === 'object' && shown[EXACT] === hashed[EXACT];
  }
  if (typeof shown !== typeof hashed || Array.isArray(shown) !== Array.isArray(hashed)) return false;
  const names = Object.keys(shown);
  return names.length === Object.keys(hashed).length && names.every((n) => Object.hasOwn(hashed, n) && sameJson(shown[n], hashed[n]));
}

/** The exported column that contradicts the hashed text it is a copy of, or
 * null. The hashed text decides every count; a copy that says something else
 * makes the export contradict itself. */
function wrongCopy(row, metadata, at) {
  if (micros(isStr(row.timestamp) && row.timestamp.replace(/\+00(:?00)?$/, 'Z').replace(' ', 'T')) !== at) return 'timestamp';
  if (!sameJson(row.metadata, metadata)) return 'metadata';
  return wrongOutcome(row, metadata);
}

/** The outcome column that contradicts the row's metadata, or null. On a row
 * that is no report all three are empty, or outcome is "unreported". */
function wrongOutcome(row, metadata) {
  const report = row.status === 'outcome_reported';
  for (const name of ['outcome', 'outcome_for', 'status_class']) {
    let [shown, hashed] = [row[name], metadata?.[name] ?? null];
    // The service stores the reported row id as a UUID, the hashed text as the app spelled it.
    if (name === 'outcome_for' && isStr(shown) && isStr(hashed)) [shown, hashed] = [shown.toLowerCase(), hashed.toLowerCase()];
    if (report ? shown !== hashed : shown !== null && !(name === 'outcome' && shown === 'unreported')) return name;
  }
  return null;
}

/** What the row hash covers, or a reason (string) why the row cannot be used.
 * Free text (user id, label, purpose, intent) may hold a newline, so the
 * fields are not split: the exported columns must rebuild the text exactly. */
function hashedRow(row) {
  if (row.chain_input === null) return 'no chain_input';
  if (sha256hex(row.chain_input) !== row.row_hash) return 'SHA-256(chain_input) is not its row_hash (row altered)';
  const columns = ['v1', row.id, row.chain_seq, row.app_id, row.app_user_id, row.connection_id, row.scope_used, row.endpoint, row.method,
    row.agent_label, row.purpose, row.user_intent, row.status, row.jti, row.granted_event_id, row.environment ?? 'unknown'];
  const start = `${columns.map((c) => c ?? '').join('\n')}\n`;
  if (!row.chain_input.startsWith(start)) return 'an exported column differs from the hashed text';
  // The same text could be cut into other columns at a line break. What the
  // service writes itself holds none, which fixes the status from the end.
  const broken = ['id', 'app_id', 'connection_id', 'status', 'jti', 'granted_event_id', 'environment'].find((c) => row[c]?.includes('\n'));
  if (broken) return `the ${broken} column holds a line break, so the columns cannot be told apart in the hashed text`;
  // JSON text and the two fields after it hold no newline.
  const rest = row.chain_input.slice(start.length).split('\n');
  if (rest.length !== 3 || !isMicros(rest[1]) || rest[2] !== (row.prev_hash ?? '')) return 'the hashed text does not end in metadata, time and previous hash';
  let metadata;
  try { metadata = rest[0] === '' ? null : parseExact(rest[0]); } catch { return 'the hashed metadata is not JSON'; }
  if (row.status === 'outcome_reported' && !(OUTCOMES.includes(metadata?.outcome) && isUuid(metadata.outcome_for)
    && (metadata.status_class ?? null) === (/^[1-5]xx$/.exec(metadata.status_class ?? '')?.[0] ?? null))) return 'an outcome report whose outcome, row id or HTTP class is none the service writes';
  if (row.status !== 'outcome_reported' && (metadata?.outcome_for ?? null) !== null) return 'its metadata reports an outcome, its status is not outcome_reported';
  const copy = wrongCopy(row, metadata, rest[1]);
  if (copy) return `the exported ${copy} differs from the hashed text`;
  return { ref: { row_id: row.id, chain_seq: Number(row.chain_seq), row_hash: row.row_hash, at: rest[1] }, status: row.status, scope: row.scope_used || null, metadata };
}

function compareWithExport() {
  const all = new Map();
  const given = new Map(); // every row, of both environments, before and after the head, and from before the chain
  const chainedRows = new Map(); // those with a position
  const legacy = new Set();
  const read = new Map();
  let named = true;
  for (const file of opts['--audit']) {
    const doc = readJson(file, '--audit', parseExact);
    const rows = Array.isArray(doc) ? doc : doc?.rows;
    if (doc?.app_id !== undefined && !check(doc.app_id === claims.app_id, `audit: ${file} is an export of app ${doc.app_id}, the summary names app ${claims.app_id}`)) return null;
    noteVersion(`audit: ${file}`, doc, AUDIT_FORMAT);
    if (doc?.format_version === 1) unusable(`--audit: ${file} is an export of format 1, from before outcome reports; the summary is compared with format 2: export again`);
    if (!Array.isArray(rows)) unusable(`--audit: ${file} has no rows[]; pass the JSON body of GET /api/v1/audit/export`);
    if (doc.app_id === undefined) named = false;
    for (const r of rows) {
      // A row from before the audit chain has chain_seq null, never none.
      if (!r || !isRowId(r.id) || !isStr(r.app_id) || !(r.environment === null || isStr(r.environment)) || !(r.chain_seq === null || isSeq(r.chain_seq))) {
        unusable(`--audit: ${file} holds an entry that is not a row of the export (id as a lower-case UUID, app_id, environment and chain_seq are needed)`);
      }
      if (!check(r.app_id === claims.app_id, `audit: ${file} holds a row of app ${r.app_id}, the summary names app ${claims.app_id}`)) return null;
    }
    for (const r of rows) {
      // Every row is read before any is left out, so that no column can move a
      // row out of the comparison: not its environment, connection or position.
      const column = wrongColumn(r);
      // A row from before the chain has no hashed text; what its own columns say must still fit.
      const unhashed = () => { const name = wrongOutcome(r, r.metadata); return name && `the ${name} column speaks of an outcome, the row is no outcome report`; };
      const h = column ?? (r.chain_seq === null ? unhashed() : hashedRow(r));
      if (typeof h === 'string') fails.push(`audit: row ${r.id}: ${h}`);
      if (given.has(r.id) && !isDeepStrictEqual(given.get(r.id), r)) fails.push(`audit: row ${r.id} is in the export twice with different content`);
      given.set(r.id, r);
      // Older than the chain means no chain field at all, and no outcome report: those came later.
      const isReport = r.status === 'outcome_reported' || OUTCOMES.includes(r.outcome) || (r.outcome_for ?? r.metadata?.outcome_for ?? null) !== null;
      if (r.chain_seq === null && (isReport || [r.prev_hash, r.row_hash, r.chain_input].some((v) => (v ?? null) !== null))) {
        fails.push(`audit: row ${r.id} has no position in the chain, yet it is not a row from before it (${isReport ? 'an outcome report' : 'it carries a hash'})`);
        continue;
      }
      if (revoke.pending_exchange) check(r.connection_id !== claims.connection_id, `audit: row ${r.id} is of this connection, yet the file says the grant was cancelled before use`);
      if (r.chain_seq === null && r.connection_id === claims.connection_id) legacy.add(r.id);
      if (r.chain_seq === null) continue;
      chainedRows.set(r.id, r);
      read.set(r.id, h);
      if ((r.environment ?? 'unknown') === claims.environment) all.set(r.id, r);
    }
  }
  if (records.unchained_rows || legacy.size) {
    notes.push(`audit: rows of this connection from before the audit chain: the file counts ${records.unchained_rows}, the export given holds ${legacy.size}. They carry no hash and are in none of the counts; this number is not checked`);
  }
  const chained = [...all.values()].sort((a, b) => a.chain_seq - b.chain_seq);
  const positions = new Map();
  for (const r of chainedRows.values()) {
    const place = `${r.environment ?? 'unknown'} ${r.chain_seq}`;
    check(!positions.has(place), `audit: rows ${positions.get(place)?.id} and ${r.id} stand at the same position ${r.chain_seq}`);
    positions.set(place, r);
  }
  // Between two positions that follow each other nothing can be missing, so the
  // later row must name the earlier one, and the first row after the head the head.
  // Only the first row a chain ever had names no earlier one, also where rows
  // between two positions are missing.
  const lowest = new Map(headSeq < 0 ? [] : [[claims.environment, headSeq]]);
  for (const r of chainedRows.values()) {
    const environment = r.environment ?? 'unknown';
    lowest.set(environment, Math.min(r.chain_seq, lowest.get(environment) ?? r.chain_seq));
  }
  for (const r of chainedRows.values()) {
    const environment = r.environment ?? 'unknown';
    check(r.prev_hash === null ? r.chain_seq === lowest.get(environment) : isHash(r.prev_hash), `audit: row ${r.id} at position ${r.chain_seq} ${r.prev_hash === null ? `names no earlier row, yet its chain has one at position ${lowest.get(environment)}` : 'has a prev_hash that is no hash'}`);
    const earlier = positions.get(`${environment} ${r.chain_seq - 1}`);
    if (earlier) check(r.prev_hash === earlier.row_hash, `audit: row ${r.id} at position ${r.chain_seq} does not follow row ${earlier.id} at position ${earlier.chain_seq}: its prev_hash is another one`);
    else if (environment === claims.environment && r.chain_seq === headSeq + 1) check(r.prev_hash === records.chain_head?.row_hash, `audit: row ${r.id} at position ${r.chain_seq} does not follow the file's chain head at position ${headSeq}: its prev_hash is another one`);
  }
  // Across a gap too: a row that names one of the rows known here names the
  // nearest known one before it, or a row in between was passed over.
  const known = new Map(headSeq < 0 ? [] : [[`${claims.environment} ${headSeq}`, { id: records.chain_head.row_id, chain_seq: headSeq, row_hash: records.chain_head.row_hash, environment: claims.environment }]]);
  for (const [place, r] of positions) known.set(place, r);
  const hashes = new Set([...known.values()].map((r) => r.row_hash));
  // A row has one successor, also when that row itself is not in the export.
  const successors = new Map();
  for (const r of chainedRows.values()) {
    if (r.prev_hash === null) continue;
    check(!successors.has(r.prev_hash), `audit: rows ${successors.get(r.prev_hash)} and ${r.id} name the same row as the one before them`);
    successors.set(r.prev_hash, r.id);
  }
  const nearest = new Map();
  for (const r of [...known.values()].sort((a, b) => a.chain_seq - b.chain_seq)) {
    const environment = r.environment ?? 'unknown';
    if (r.prev_hash && hashes.has(r.prev_hash)) check(r.prev_hash === nearest.get(environment)?.row_hash, `audit: row ${r.id} at position ${r.chain_seq} names a row of the export or the file's chain head as the one before it, and that is not the nearest one`);
    nearest.set(environment, r);
  }
  // The service keeps one report per check, stored after an allowed check of the
  // same connection. Looked at over every row given, also those left out below:
  // a report filed elsewhere or after the head must not go missing unseen.
  const reportOf = new Map();
  for (const r of chainedRows.values()) {
    const h = read.get(r.id);
    if (h.status !== 'outcome_reported') continue;
    const target = h.metadata.outcome_for.toLowerCase(); // stored as the app spelled it
    const source = given.get(target);
    check(!reportOf.has(target), `audit: rows ${reportOf.get(target)} and ${r.id} both report an outcome for check ${target}`);
    check(!source || (ALLOWED.includes(source.status) && (source.chain_seq === null || (source.chain_seq < r.chain_seq && source.environment === r.environment)) && source.connection_id === r.connection_id), `audit: row ${r.id} reports an outcome for row ${target}, which is not an earlier allowed check of its connection`);
    reportOf.set(target, r.id);
  }
  // The head is looked up by its id and by its position: another row there contradicts the file.
  const head = all.get(records.chain_head?.row_id);
  for (const r of [given.get(records.chain_head?.row_id), chained.find((x) => x.chain_seq === headSeq)]) {
    if (r) check(r.id === records.chain_head.row_id && r.row_hash === records.chain_head.row_hash && r.chain_seq === headSeq, `audit: the file's chain head is row ${records.chain_head.row_id} at position ${headSeq}; the export has row ${r.id} at position ${r.chain_seq}${r.id === records.chain_head.row_id && r.chain_seq === headSeq ? ' with another hash' : ''}`);
  }
  const chain = chained.filter((r) => r.chain_seq <= headSeq);
  if (chain.length === 0 && records.held_from === null) {
    // Later rows are fine, but nothing was compared; when they were stored is
    // not known here, only where they stand in the chain.
    const found = !all.size ? 'holds none' : headSeq < 0 ? `holds ${all.size}, with no chain head in the file to place them by` : `holds ${all.size}, all past the file's chain head (${headSeq})`;
    const none = `no row was compared: the file says none was held for this app and environment, and the audit export given ${found}${named ? '' : ' (it does not name its app)'}`;
    if (headSeq < 0) return none;
    // Retention deleted every row; the head is kept apart and outlives them.
    notes.push('audit: the file says no row was held any more, so its chain head cannot be checked against a row');
    return `${none}; its chain head is not checked`;
  }
  if (!check(chain.length > 0 || headSeq < 0, `audit: the export holds no chained row of app ${claims.app_id} (${claims.environment}) up to the file's chain head`)) return null;

  const held = [];
  let older = 0;
  const hashed = chain.map((r) => read.get(r.id));
  let unclear = 0;
  for (const [i, r] of chain.entries()) {
    // Every row counts here, not only this connection's: a row moved to
    // another connection in the export would otherwise go missing unseen.
    const h = hashed[i];
    if (typeof h === 'string') continue; // reported above
    if (r.connection_id !== claims.connection_id) {
      // A user id or a free text may hold a line break, and then the same text
      // also reads with this connection's id in the connection column.
      if (r.chain_input.includes(`\n${claims.connection_id}\n`)) unclear++;
      continue;
    }
    // Deleted by retention before the file was made, or so the file says.
    if (records.held_from === null || h.ref.at < records.held_from) older++;
    else held.push(h);
  }
  if (older) notes.push(`audit: the export holds ${older} rows of this connection from before ${records.held_from ?? 'the file was made'}; the file says they were no longer held, and they are not counted here`);

  const cut = held.filter((h) => ALLOWED.includes(h.status) && h.scope?.includes('\n')).length;
  if (cut) notes.push(`audit: ${cut} allowed checks have a scope with a line break; the hash cannot say where such a scope ends`);
  if (unclear) notes.push(`audit: ${unclear} rows filed under another connection, or none, hold this connection's id on a line of its own in their hashed text (a line break in a user id or a free text allows that). The hash cannot say which column it belongs to; they are not counted here`);

  // Is a row that is missing from BOTH the export and the file visible? Only
  // when the export runs unbroken from the oldest row held to the head.
  const unbroken = chain.every((r, i) => i === 0 || r.prev_hash === chain[i - 1].row_hash);
  const firstHash = hashed[0];
  const startsAt = typeof firstHash === 'string' ? undefined : firstHash?.ref.at;
  // The first row given may name an earlier one of the very same time. When the
  // file says the first row of the chain was held, that one is missing here.
  const earlierHeld = startsAt === records.held_from && records.held_from_is_chain_start === true && chain[0].prev_hash !== null;
  const reachesBack = startsAt !== undefined && (records.held_from === null || startsAt <= records.held_from) && !earlierHeld;
  // From the chain's first row to the head nothing is missing, whatever time the file says it reads from.
  const fromFirst = !!head && !!chain.length && chain[0].prev_hash === null;
  if (records.held_from !== null) {
    const oldest = chain[hashed.findIndex((h) => h.ref?.at === records.held_from)];
    const described = !!oldest && (oldest.prev_hash === null) === records.held_from_is_chain_start;
    // What the rows given say about it holds with others missing too. Rows are
    // dated in chain order, so nothing is older than the chain's first row, and
    // nothing stands between a row and the one that names it.
    const contradicts = (r, i) => {
      const at = hashed[i].ref?.at;
      if (at === undefined) return false; // reported above
      if (records.held_from_is_chain_start && at < records.held_from) return true;
      if (r.prev_hash === null) return records.held_from < at || (records.held_from === at) !== records.held_from_is_chain_start;
      return i > 0 && r.prev_hash === chain[i - 1].row_hash && hashed[i - 1].ref?.at < records.held_from && records.held_from < at;
    };
    check(!chain.some(contradicts) && (described || !unbroken || !(reachesBack || fromFirst)), 'audit: the oldest row the file says is held is not in the export as described');
  }
  const whole = headSeq < 0 || (unbroken && reachesBack && !!head);
  const why = !head ? 'it does not reach the chain head the file names'
    : earlierHeld ? 'its first row names an earlier one, and the file says the first row of the chain was held'
    : !reachesBack ? `it starts later than ${records.held_from}, from where the file read`
      : 'rows between its first and last are missing (a filtered export, or a page left out)';
  if (!whole) notes.push(`audit: the export is not the whole stretch the file covers: ${why}. A row missing from both would not show here; export the whole app and environment without filters`);

  if (whole && startsAt !== undefined && startsAt === records.held_from && chain[0].prev_hash !== null) {
    notes.push(`audit: the first row given is dated ${startsAt}, from where the file read, and names an earlier row; that one is taken as deleted by retention. A row of the very same time, missing from both, would not show`);
  }

  const reports = new Map(held.filter((h) => h.status === 'outcome_reported').map((h) => [h.metadata.outcome_for.toLowerCase(), h]));
  const checks = held.filter((h) => ALLOWED.includes(h.status)).map((h) => {
    const o = reports.get(h.ref.row_id);
    return { ...h.ref, scope: h.scope, outcome: o ? { reported: o.metadata.outcome, reported_at: o.ref.at, row_id: o.ref.row_id, chain_seq: o.ref.chain_seq, row_hash: o.ref.row_hash } : null };
  });
  const at = (place) => checks.filter((c) => placeOf(c.at) === place);
  const open = (list) => list.filter((c) => c.outcome === null);
  const heldBefore = at('before');
  const openBefore = open(heldBefore);

  function same(name, claimed, found) {
    if (claimed === found) return;
    fails.push(`audit: ${name}: the file says ${claimed}, the export holds ${found}${found < claimed && !whole ? ' (the export is not the whole stretch, see the note)' : ''}`);
  }
  function sameList(name, group, found) {
    same(name, group.count, found.length);
    const byId = new Map(found.map((f) => [f.row_id, f]));
    group.rows.forEach((r, i) => {
      const match = byId.get(r.row_id);
      if (!match) fails.push(`audit: ${name}: listed row ${r.row_id} is not in the export's group`);
      else if (!isDeepStrictEqual(match, r)) fails.push(`audit: ${name}: row ${r.row_id} differs from the export`);
      else if (group.count === found.length && found[i].row_id !== r.row_id) fails.push(`audit: ${name}: the file does not list the rows nearest to the revoke (row ${found[i].row_id} is left out or moved)`);
    });
  }
  same(`allowed checks before ${until}`, before.count, heldBefore.length);
  if (before.last) check(isDeepStrictEqual(before.last, heldBefore.at(-1)), `audit: the last allowed check before ${until} is another one in the export`);
  sameList(`outcomes reported at or after ${since}`, before.reported_after_revoke, heldBefore.filter((c) => c.outcome && c.outcome.reported_at >= hi).reverse());
  same('outcomes reported at an unknown order to the revoke', before.reported_order_not_known, heldBefore.filter((c) => c.outcome && placeOf(c.outcome.reported_at) === 'order_not_known').length);
  sameList(`unresolved checks before ${until}`, before.unresolved, openBefore.filter((c) => c.scope !== null).reverse());
  same('unresolved checks that named no scope', before.unresolved.named_no_scope, openBefore.filter((c) => c.scope === null).length);
  sameList('checks of unknown order', unknown, at('order_not_known'));
  same('unresolved checks of unknown order', unknown.unresolved, open(at('order_not_known')).length);
  sameList(`allowed checks dated at or after ${since}`, late, at('at_or_after'));
  same(`unresolved checks dated at or after ${since}`, late.unresolved, open(at('at_or_after')).length);
  for (const o of OUTCOMES) same(`checks reported ${o}`, allowed.outcomes_reported[o], checks.filter((c) => c.outcome?.reported === o).length);
  const ids = new Set(held.map((h) => h.ref.row_id));
  same('reports whose check is no longer held', records.reports_without_check, [...reports.keys()].filter((id) => !ids.has(id)).length);

  const rest = held.filter((h) => ![...ALLOWED, 'outcome_reported'].includes(h.status));
  for (const [name, group, others, place] of [
    [`dated at or after ${since}`, refused, claims.other_rows_after, 'at_or_after'],
    ['of unknown order', refusedUnknown, claims.other_rows_order_not_known, 'order_not_known'],
  ]) {
    const here = rest.filter((h) => placeOf(h.ref.at) === place);
    for (const reason of REFUSED) {
      const g = group.by_reason.find((x) => x.reason === reason);
      const rows = here.filter((h) => h.status === reason);
      same(`refused checks ${name} (${reason})`, g?.count ?? 0, rows.length);
      if (g && rows.length === g.count) check(isDeepStrictEqual(g.first, rows[0].ref) && isDeepStrictEqual(g.last, rows.at(-1).ref), `audit: refused checks ${name} (${reason}): first or last row differs from the export`);
    }
    const unclassified = here.filter((h) => !REFUSED.includes(h.status));
    same(`other rows ${name}`, others, unclassified.length);
    if (unclassified.length) notes.push(`audit: statuses counted as other rows ${name}: ${[...new Set(unclassified.map((h) => h.status))].join(', ')}`);
  }
  // The file counts nothing, so rows of an older or fuller export confirm nothing.
  if (records.held_from === null && headSeq >= 0) {
    return `no count was confirmed: the file says no row was held any more when it was made, and the audit export given still holds ${chain.length} up to its chain head`;
  }
  if (whole && unclear) return `counts and listed rows of the audit chain matched in the audit export, ${unclear} rows of unclear connection left out (see the note)`;
  return whole ? 'every count and listed row of the audit chain matched in the audit export' : 'counts and listed rows of the audit chain matched in the audit export given, which is not the whole stretch';
}

function compareWithTrail() {
  const doc = readJson(opts['--ledger'], '--ledger');
  const events = Array.isArray(doc) ? doc : doc?.events;
  if (!Array.isArray(events)) unusable('--ledger has no events[]; pass the body of GET /api/v1/consent/export');
  if (doc.app_id !== undefined && !check(doc.app_id === claims.app_id, `ledger: this is an export of app ${doc.app_id}, the summary names app ${claims.app_id}`)) return;
  noteVersion('ledger', doc, CONSENT_FORMAT);
  const trail = revoke.trail_row;
  if (!trail) { fails.push('ledger: the file names no trail row for this revoke, so there is nothing to compare'); return; }
  const row = events.find((e) => e?.id === trail.row_id);
  if (!check(row, `ledger: no event with id ${trail.row_id} in the export (combine every page first)`)) return;
  if (!check(typeof row.chain_input === 'string' && isHash(trail.row_hash), 'ledger: the revoke\'s row is from before the consent trail was chained; it carries no hash to check')) return;
  check(sha256hex(row.chain_input) === row.row_hash, 'ledger: SHA-256(chain_input) is not the row\'s row_hash (row altered)');
  check(sha256hex(row.chain_input) === trail.row_hash, 'ledger: the row\'s hash is not the one in the file');
  // v1, id, app_id, app_user_id, caller_class, scope_group, event, actor,
  // environment, terms_version, metadata, created_at, prev_hash. A user id may
  // hold a line break, so the fields after it are counted from the end.
  const f = row.chain_input.split('\n');
  const [event, actor, environment, , metadata, createdAt] = f.slice(-7);
  let m = null;
  try { m = JSON.parse(metadata); } catch { /* reported below */ }
  if (!check(f.length >= 13 && f[0] === 'v1' && m, 'ledger: chain_input is not in the v1 consent format')) return;
  check(f[1] === trail.row_id && f[2] === claims.app_id && event === 'connection_revoked' && environment === claims.environment && m.connection_id === claims.connection_id, 'ledger: the hashed row is not the revoke of this connection in this app and environment');
  for (const [column, value] of [['event', event], ['actor', actor], ['app_id', f[2]], ['environment', environment]]) {
    if (row[column] !== undefined && row[column] !== value) notes.push(`ledger: exported column ${column} (${JSON.stringify(row[column])}) differs from the hashed value; the hashed value was used`);
  }
  check(createdAt === trail.at, 'ledger: the hashed time differs from the file\'s');
  // The hosted step and the kill switch are named by the row's actor.
  const by = { consent_page: 'user_at_consent_page', kill_switch: 'kill_switch' }[actor]
    ?? (['app_api_key', 'owner_dashboard'].includes(m.revoked_by) ? m.revoked_by : 'not_recorded');
  // Only the row of a grant cancelled before its exchange says true; every other revoke's row leaves it out.
  const cancelled = m.pending_exchange === undefined ? false : m.pending_exchange;
  check(cancelled === revoke.pending_exchange, `ledger: the hashed row ${cancelled === false ? 'does not say pending_exchange true' : `says pending_exchange ${Object(cancelled) === cancelled ? 'neither true nor false' : JSON.stringify(cancelled)}`}, the file says ${revoke.pending_exchange}`);
  check(by === revoke.revoked_by, `ledger: the hashed row says revoked by ${by}, the file says ${revoke.revoked_by}`);
}

const checked = opts['--audit'].length ? compareWithExport() : 'its rows were not checked: pass --audit';
if (opts['--ledger']) compareWithTrail();
finish(claims, `${checked}${opts['--ledger'] ? '; the revoke\'s row matched in the consent export' : ''}`);
