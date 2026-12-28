#!/usr/bin/env node
/**
 * verify-revocation-receipt.mjs — offline verifier for AgentAdmit signed
 * revocation receipts. Plain Node.js crypto, no dependencies, no network.
 *
 * A revocation receipt is a signed record of when the app revoked the
 * agent's access. Every revoke answer carries one (FORMATS.md section 7):
 * the single and bulk answers of POST /api/v1/revoke and the revoke on the
 * hosted review step.
 *
 * Usage:
 *   node verify-revocation-receipt.mjs <receipt> (--public-key key.pem | --keys signing-keys.json)
 *        [--ledger consent-export.json] [--expect '<json>'] [--issuer https://agentadmit.com]
 *
 * <receipt> may be (use - for stdin):
 *   - the compact receipt itself (the .jwt file the hosted page saves)
 *   - a revoke answer body carrying `revocation_receipt`
 *   - a bulk revoke answer carrying `revocation_receipts[]` (every receipt
 *     is verified; --expect '{"connection_id":"..."}' selects one)
 *
 * --keys takes the body of GET /api/v1/apps/{app_id}/signing-keys (public,
 * no sign-in); the key is chosen by the receipt's `kid`. --public-key takes
 * one RSA public key in PEM form instead.
 *
 * --ledger takes the body of GET /api/v1/consent/export (the app owner's
 * export). The verifier then finds the `connection_revoked` row the receipt
 * names, recomputes SHA-256 of its chain_input, compares it with the
 * receipt's ledger_row_hash, and reads the connection id, app, environment
 * and request id from the HASHED chain_input itself. Chain continuity of the
 * export is checked by verify_consent_chain.py.
 *
 * --expect binds the receipt to what you already know (for example the
 * connection you are asking about). Every key must equal the same claim.
 *
 * Ceiling, stated plainly: a pass proves the app's signing key signed this
 * record of the revoke, and (with --ledger) that the record points at that
 * row of the app's tamper-evident consent trail. It does not prove the agent
 * stopped: a call already past verification when the revoke landed still
 * finishes (App Owner Guide, "Revocation boundary").
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

const TYP = 'agentadmit-revocation-receipt+jwt';
const TYPE = 'agentadmit.revocation_receipt.v1';
const REVOKED_BY = new Set(['app_api_key', 'owner_dashboard', 'user_at_consent_page', 'kill_switch', 'not_recorded']);
/** Why an answer carries no receipt. */
const UNAVAILABLE = ['ledger_write_failed', 'signing_key_unavailable', 'no_ledger_row'];

const args = process.argv.slice(2);
const VALUE_FLAGS = new Set(['--public-key', '--keys', '--ledger', '--expect', '--issuer']);
const usage = 'usage: node verify-revocation-receipt.mjs <receipt|-> (--public-key key.pem | --keys signing-keys.json) [--ledger consent-export.json] [--expect json] [--issuer url]';
/** One printed line stays one line: a text from the input could hold a line
 * break and read as another result. */
const oneLine = (text) => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const say = (line) => console.log(oneLine(line));
/** The input or an argument cannot be used: nothing was verified. */
function unusable(message) { console.error(oneLine(message)); process.exit(2); }
function misused(message) { console.error(`${oneLine(message)}\n${usage}`); process.exit(2); }
// An argument that is dropped (no value, given twice, unknown) would skip a
// check that was asked for, so each of these ends here.
const opts = {};
let src = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (VALUE_FLAGS.has(a)) {
    if (opts[a] !== undefined) misused(`${a} is given twice`);
    if (!args[++i]) misused(`${a} needs a value`);
    opts[a] = args[i];
  } else if (a.startsWith('--') || src !== null) misused(`unexpected argument ${a}`);
  else src = a;
}
const opt = (name) => opts[name] ?? null;
if (!src || !opt('--public-key') === !opt('--keys')) unusable(usage); // one source for the key, not two
let expected = null;
try { if (opt('--expect')) expected = JSON.parse(opt('--expect')); } catch { unusable('--expect is not JSON'); }
if (opt('--expect') && (!expected || typeof expected !== 'object' || Array.isArray(expected) || !Object.keys(expected).length)) unusable('--expect must be a JSON object that names at least one claim');
const ISSUER = opt('--issuer') ?? 'https://agentadmit.com';

function readText(file, what) {
  try { return fs.readFileSync(file, 'utf8'); } catch (e) { return unusable(`${what}: cannot be read (${e.message})`); }
}
function readJson(file, what) {
  const text = readText(file, what);
  try { return JSON.parse(text); } catch (e) { return unusable(`${what}: ${file} is not JSON (${e.message})`); }
}
/** `make` gives a public key object; a key that is none ends here. */
function readKey(what, make) {
  try { return make(); } catch (e) { return unusable(`${what}: the key cannot be read (${e.message})`); }
}
const raw = readText(src === '-' ? 0 : src, 'the input').trim();
const sha256hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

/** A UTC time that exists: February 30 would parse as March 2, so the parsed
 * time must read the same again. */
function isTime(v) {
  const m = typeof v === 'string' && /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,6})?Z$/.exec(v);
  if (!m) return false;
  const parsed = new Date(`${m[1]}Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(m[1]);
}

/** The bytes of one part of a compact JWS, or an error: Node skips characters
 * that are not base64url, and other readers do not. */
function b64uPart(part) {
  const bytes = Buffer.from(part, 'base64url');
  if (!part || bytes.toString('base64url') !== part) throw new Error('not base64url');
  return bytes;
}
/** Header, claims and signature of a compact JWS, or a sentence (string). */
function parseJws(jws) {
  const parts = jws.split('.');
  if (parts.length !== 3) return 'not a compact JWS (three dot-separated parts)';
  try {
    const [header, claims] = parts.slice(0, 2).map((p) => JSON.parse(b64uPart(p).toString('utf8')));
    if (!header || !claims || typeof header !== 'object' || typeof claims !== 'object') throw new Error();
    return { header, claims, signature: b64uPart(parts[2]), signed: `${parts[0]}.${parts[1]}` };
  } catch { return 'header, payload or signature is not base64url, or the first two are no JSON object'; }
}

// ---- collect the receipts to check ----
let receipts = [];
/** What one answer or bulk entry says: a receipt, or null and a documented
 * reason. Anything else (neither, both, another type) is no answer of the
 * service; the return value is then the sentence that says so. */
function wrongAnswer(entry) {
  const { revocation_receipt: receipt, revocation_receipt_unavailable: reason } = entry;
  if (typeof receipt === 'string' && receipt) return reason === undefined ? null : 'it carries a receipt and a reason why there is none';
  if (receipt !== null) return 'it carries neither a receipt nor null in its place';
  return UNAVAILABLE.includes(reason) ? null : `it carries no receipt, and the reason given is ${reason === undefined ? 'missing' : `${JSON.stringify(reason)}, which is none of ${UNAVAILABLE.join(', ')}`}`;
}
function refuse(message) { say(`FAIL: ${message}`); process.exit(1); }
if (raw.startsWith('{')) {
  let body;
  try { body = JSON.parse(raw); } catch { unusable('the input starts like a JSON answer and is not JSON'); }
  const single = ['revocation_receipt', 'revocation_receipt_unavailable', 'connection_id'].filter((k) => k in body);
  const bulk = ['revocation_receipts', 'connection_ids', 'revoked_count'].filter((k) => k in body);
  if (single.length && bulk.length) refuse(`the answer mixes the single form (${single.join(', ')}) and the bulk form (${bulk.join(', ')})`);
  if (bulk.length) {
    // Each connection the answer names has one entry of its own, and each entry
    // is of a connection the answer names: more, fewer or a double is not it.
    const entries = body.revocation_receipts;
    if (!Array.isArray(entries)) refuse('the bulk answer has no revocation_receipts[]');
    const labels = entries.map((r) => r?.connection_id);
    if (!labels.every((id) => typeof id === 'string' && id)) refuse('an entry of the bulk answer names no connection');
    if (!Array.isArray(body.connection_ids)) refuse('the bulk answer has no connection_ids[]');
    const [labelled, stated] = [new Set(labels), new Set(body.connection_ids)];
    const missing = body.connection_ids.filter((id) => !labelled.has(id));
    const extra = labels.filter((id) => !stated.has(id));
    if (missing.length || extra.length || labelled.size !== labels.length || body.connection_ids.length !== labels.length) {
      refuse(`the bulk answer does not hold one entry for each connection${missing.length ? ` (none for ${missing.join(', ')})` : ''}${extra.length ? ` (${extra.join(', ')} is not in connection_ids)` : ''}`);
    }
    if (body.revoked_count !== labels.length) refuse(`the bulk answer says ${JSON.stringify(body.revoked_count)} connections were revoked and names ${labels.length}`);
    for (const r of entries) {
      const wrong = wrongAnswer(r);
      if (wrong) refuse(`the entry of ${r.connection_id}: ${wrong}`);
    }
    for (const r of entries) {
      if (expected?.connection_id !== undefined && r.connection_id !== expected.connection_id) {
        if (!r.revocation_receipt) continue;
        // Not asked for, so its signature is not checked; what it says it is must still fit the answer.
        const other = parseJws(r.revocation_receipt);
        if (typeof other === 'string') refuse(`the receipt of ${r.connection_id}: ${other}`);
        const named = other.claims.connection_id;
        if (named !== r.connection_id) refuse(`the answer names connection ${r.connection_id}, its receipt names ${named}`);
        say(`note: ${r.connection_id}: not asked for, its receipt was not verified`);
        continue;
      }
      if (r.revocation_receipt) receipts.push({ jws: r.revocation_receipt, connection_id: r.connection_id });
      else say(`note: ${r.connection_id}: no receipt (${r.revocation_receipt_unavailable})`);
    }
  } else if (single.length) {
    const wrong = wrongAnswer(body);
    if (wrong) refuse(`the answer is not in the documented form: ${wrong}`);
    if (body.connection_id !== undefined && !(typeof body.connection_id === 'string' && body.connection_id)) refuse('the answer\'s connection_id is not a connection');
    if (body.revocation_receipt === null) refuse(`the answer carries no receipt (${body.revocation_receipt_unavailable})`);
    receipts.push({ jws: body.revocation_receipt, connection_id: body.connection_id ?? null });
  }
} else {
  receipts.push({ jws: raw, connection_id: null });
}
if (receipts.length === 0) { say('FAIL: no revocation receipt found in the input'); process.exit(1); }

// ---- keys ----
function loadKeys() {
  if (opt('--public-key')) return { pem: readKey('--public-key', () => crypto.createPublicKey(readText(opt('--public-key'), '--public-key'))) };
  const set = readJson(opt('--keys'), '--keys');
  const list = Array.isArray(set) ? set : set?.keys;
  if (!Array.isArray(list)) unusable('--keys: expected { keys: [...] } (GET /api/v1/apps/{app_id}/signing-keys)');
  return { set: list, appId: Array.isArray(set) ? null : set.app_id ?? null };
}
const keys = loadKeys();
function keyFor(kid) {
  if (keys.pem) return keys.pem;
  const k = keys.set.find((x) => x?.kid === kid);
  if (!k) return null;
  if (k.kty === 'RSA' && k.n && k.e) return readKey('--keys', () => crypto.createPublicKey({ key: { kty: 'RSA', n: k.n, e: k.e }, format: 'jwk' }));
  if (k.public_key_pem) return readKey('--keys', () => crypto.createPublicKey(k.public_key_pem));
  return null;
}

// ---- ledger (consent export) ----
let ledger = null;
let ledgerApp;
if (opt('--ledger')) {
  const doc = readJson(opt('--ledger'), '--ledger');
  ledger = Array.isArray(doc) ? doc : doc?.events;
  ledgerApp = doc?.app_id;
  if (!Array.isArray(ledger)) { say('FAIL: --ledger has no events[]; pass the body of GET /api/v1/consent/export'); process.exit(2); }
}

/** chain_input v1 of a consent event (the database trigger's format):
 *  v1, id, app_id, app_user_id, caller_class, scope_group, event, actor,
 *  environment, terms_version, metadata JSON, created_at, prev_hash. A user id
 *  may hold a line break, so the fields after it are counted from the end. */
function parseChainInput(ci) {
  const f = ci.split('\n');
  if (f.length < 13 || f[0] !== 'v1') return null;
  const [event, actor, environment, , json, created_at] = f.slice(-7);
  let metadata = null;
  try { metadata = JSON.parse(json); } catch { return null; }
  return { id: f[1], app_id: f[2], event, actor, environment, metadata, created_at };
}

function verifyOne({ jws, connection_id: labelled }) {
  const fails = [];
  const notes = [];
  const jwsParts = parseJws(jws);
  if (typeof jwsParts === 'string') return { fails: [jwsParts], notes, claims: null };
  const { header, claims, signature, signed } = jwsParts;

  if (labelled !== null && labelled !== claims.connection_id) fails.push(`the answer names connection ${labelled}, the signed receipt names ${claims.connection_id}`);
  if (header.alg !== 'RS256') fails.push(`header alg is ${JSON.stringify(header.alg)}, expected "RS256"`);
  if (header.typ !== TYP) fails.push(`header typ is ${JSON.stringify(header.typ)}, expected "${TYP}" (an access token or other JWT is not a receipt)`);
  if (typeof header.kid !== 'string' || !header.kid) fails.push('header has no kid');

  const key = keyFor(header.kid);
  if (!key) fails.push(`no public key with kid ${JSON.stringify(header.kid)} in --keys (a key in state staged, compromised or destroyed is not listed)`);
  else {
    const ok = crypto.verify('RSA-SHA256', Buffer.from(signed), key, signature);
    if (!ok) fails.push('signature does not verify with the app public key');
  }

  if (claims.type !== TYPE) fails.push(`claim type is ${JSON.stringify(claims.type)}, expected "${TYPE}"`);
  if (claims.iss !== ISSUER) fails.push(`claim iss is ${JSON.stringify(claims.iss)}, expected "${ISSUER}"`);
  for (const k of ['app_id', 'connection_id', 'revoked_at', 'revoked_by', 'environment', 'request_id', 'ledger_event_id', 'ledger_row_hash']) {
    if (typeof claims[k] !== 'string' || !claims[k]) fails.push(`claim ${k} missing or not a string`);
  }
  if (typeof claims.pending_exchange !== 'boolean') fails.push('claim pending_exchange missing or not a boolean');
  if (typeof claims.request_id_in_ledger !== 'boolean') fails.push('claim request_id_in_ledger missing or not a boolean');
  if (typeof claims.iat !== 'number') fails.push('claim iat missing or not a number');
  if (claims.revoked_by && !REVOKED_BY.has(claims.revoked_by)) fails.push(`claim revoked_by ${JSON.stringify(claims.revoked_by)} is not one of ${[...REVOKED_BY].join(', ')}`);
  if (claims.environment && !['live', 'test'].includes(claims.environment)) fails.push(`claim environment ${JSON.stringify(claims.environment)} is not live or test`);
  if (claims.ledger_row_hash && !/^[0-9a-f]{64}$/.test(claims.ledger_row_hash)) fails.push('claim ledger_row_hash is not 64 lowercase hex characters');
  if (claims.request_id && !/^rrq_[A-Za-z0-9]{24}$/.test(claims.request_id)) fails.push('claim request_id is not rrq_ plus 24 base62 characters');
  if (claims.revoked_at && !isTime(claims.revoked_at)) fails.push('claim revoked_at is not a UTC time, or names a day or an hour that does not exist');
  if ('scopes' in claims || 'sub' in claims) fails.push('payload carries scopes or sub: this is not a revocation receipt');
  if (keys.appId && claims.app_id && keys.appId !== claims.app_id) fails.push(`--keys are for app ${keys.appId}, the receipt names app ${claims.app_id}`);

  if (expected) {
    for (const [k, v] of Object.entries(expected)) {
      if (JSON.stringify(claims[k]) !== JSON.stringify(v)) fails.push(`--expect ${k}: receipt says ${JSON.stringify(claims[k])}, expected ${JSON.stringify(v)}`);
    }
  }

  if (ledger && ledgerApp !== undefined && ledgerApp !== claims.app_id) fails.push(`ledger: this is an export of app ${ledgerApp}, the receipt names app ${claims.app_id}`);
  else if (ledger) {
    const row = ledger.find((e) => e && e.id === claims.ledger_event_id);
    if (!row) fails.push(`ledger: no event with id ${claims.ledger_event_id} in the export (combine every page first)`);
    else if (typeof row.chain_input !== 'string' || typeof row.row_hash !== 'string') fails.push('ledger: the named event is not chained (no chain_input or row_hash)');
    else {
      const recomputed = sha256hex(row.chain_input);
      if (recomputed !== row.row_hash) fails.push('ledger: SHA-256(chain_input) does not equal the row\'s row_hash (row altered)');
      if (recomputed !== claims.ledger_row_hash) fails.push('ledger: the row\'s hash does not equal the receipt\'s ledger_row_hash');
      const h = parseChainInput(row.chain_input);
      if (!h) fails.push('ledger: chain_input is not in the v1 consent format');
      else {
        if (h.id !== claims.ledger_event_id) fails.push('ledger: hashed id differs from the receipt\'s ledger_event_id');
        if (h.event !== 'connection_revoked') fails.push(`ledger: hashed event is ${JSON.stringify(h.event)}, expected "connection_revoked"`);
        if (h.app_id !== claims.app_id) fails.push('ledger: hashed app_id differs from the receipt');
        if (h.environment !== claims.environment) fails.push('ledger: hashed environment differs from the receipt');
        if (h.metadata?.connection_id !== claims.connection_id) fails.push('ledger: hashed metadata.connection_id differs from the receipt');
        if (claims.request_id_in_ledger === true && h.metadata?.receipt_request_id !== claims.request_id) fails.push('ledger: hashed metadata.receipt_request_id differs from the receipt\'s request_id');
        // The hosted step and the kill switch are named by the row's actor.
        const by = { consent_page: 'user_at_consent_page', kill_switch: 'kill_switch' }[h.actor]
          ?? (['app_api_key', 'owner_dashboard'].includes(h.metadata?.revoked_by) ? h.metadata.revoked_by : 'not_recorded');
        if (by !== claims.revoked_by) fails.push(`ledger: the hashed row says revoked by ${by}, the receipt says ${claims.revoked_by}`);
        // Only the row of a grant cancelled before its exchange says true; every other revoke's row leaves it out.
        const cancelled = h.metadata?.pending_exchange === undefined ? false : h.metadata.pending_exchange;
        if (cancelled !== claims.pending_exchange) fails.push(`ledger: the hashed row ${cancelled === false ? 'does not say pending_exchange true' : `says pending_exchange ${Object(cancelled) === cancelled ? 'neither true nor false' : JSON.stringify(cancelled)}`}, the receipt says ${claims.pending_exchange}`);
        if (claims.request_id_in_ledger === false && h.metadata?.receipt_request_id != null) fails.push('request_id_in_ledger is false, yet the hashed row holds a request id');
        if (claims.request_id_in_ledger === false) notes.push('request_id_in_ledger is false: the row was written before receipts existed, so the request id is not in it');
        for (const [col, val] of [['event', h.event], ['app_id', h.app_id], ['environment', h.environment]]) {
          if (row[col] !== undefined && row[col] !== val) notes.push(`ledger: exported column ${col} (${JSON.stringify(row[col])}) differs from the hashed value; the hashed value was used`);
        }
      }
    }
  }
  return { fails, notes, claims };
}

let failed = 0;
for (const r of receipts) {
  const { fails, notes, claims } = verifyOne(r);
  const label = claims?.connection_id ?? r.connection_id ?? 'receipt';
  for (const n of notes) say(`note: ${label}: ${n}`);
  if (fails.length) {
    failed++;
    say(`FAIL: ${label}`);
    for (const f of fails) say(`  - ${f}`);
  } else {
    say(`PASS: ${label}: signed record that app ${claims.app_id} (${claims.environment}) revoked this connection at ${claims.revoked_at}, by ${claims.revoked_by}${claims.pending_exchange ? ', before the agent exchanged its one-time token' : ''}; ledger row ${claims.ledger_event_id}${ledger ? ' found, hash recomputed and matched' : ' (not checked: pass --ledger)'}`);
  }
}
say('Ceiling: this is a signed record of when the app revoked the agent\'s access, not proof the agent stopped; a call already past verification when the revoke landed still finishes.');
process.exit(failed ? 1 : 0);
