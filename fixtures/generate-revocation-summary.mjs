#!/usr/bin/env node
/**
 * Regenerates the revocation-summary fixtures (FORMATS.md section 8) with
 * fresh synthetic material: a throwaway RSA key, placeholder identifiers,
 * chain inputs assembled the way the service's database trigger does. The
 * claims are written out by hand below, not computed by the verifier's rules.
 *
 *   node fixtures/generate-revocation-summary.mjs
 *
 * Fixture matrix (verify-revocation-summary.mjs):
 *   revocation-summary-valid.jwt + summary-signing-keys.json + summary-audit-export.json + summary-ledger.json   PASS
 *   revocation-summary-answer.json     the route's JSON answer                     PASS
 *   revocation-summary-two-clocks.jwt  a revoke dated by another clock             PASS (order_not_known)
 *   revocation-summary-tampered.jwt    the in-flight check edited out after signing FAIL (signature)
 *   summary-signing-keys-wrong-key.json another key under the same kid             FAIL (signature)
 *   revocation-summary-fewer-in-flight.jwt  signed, consistent, but one in-flight check short   FAIL with --audit only
 *   revocation-summary-wrong-sum.jwt   signed, its counts do not add up            FAIL without --audit
 *   revocation-summary-misfiled-refusal.jwt  signed, refusals filed as other rows  FAIL with --audit
 *   revocation-summary-all-pruned.jwt + summary-audit-export-empty.json  no row held any more  PASS, head not checked
 *   summary-audit-export-other-app.json  an empty export of another app           FAIL (names the app)
 *   summary-audit-export-altered.json  a row given to another connection           FAIL (row)
 *   summary-audit-export-outcome-copy.json  a report's outcome column contradicts its hashed text  FAIL (row)
 *   summary-audit-export-no-outcome-column.json  a report without its outcome column  FAIL (row)
 *   revocation-summary-outcome-totals.jwt  signed, totals smaller than the outcomes listed  FAIL without --audit
 *   summary-ledger-other-app.json      the consent export of another app           FAIL (names the app)
 *   summary-audit-export-other-head.json  another row at the file's chain head      FAIL (names both)
 *   summary-audit-export-legacy.json   one row from before the audit chain         PASS, its number shown as not checked
 *   summary-audit-export-unchained-report.json  an outcome report outside the chain  FAIL (row)
 *   summary-audit-export-two-reports.json  two reports for one check, both hashed  FAIL (names both)
 *   revocation-summary-crowded-refusals.jwt  signed, more refusals than positions   FAIL without --audit
 *   summary-audit-export-self-report.json  a report that names itself, hashed      FAIL (row)
 *   summary-audit-export-report-elsewhere.json  a second report for a check, under another connection  FAIL (names both)
 *   revocation-summary-older-refusal.jwt  signed, a refusal older than the oldest row held  FAIL without --audit
 *   revocation-summary-overlapping-refusals.jwt  signed, two reasons that need one position  FAIL without --audit
 *   revocation-summary-crowded-before.jwt  signed, more unlisted checks than positions before the last one  FAIL without --audit
 *   revocation-summary-no-such-day.jwt  signed, revoked on February 30            FAIL (form)
 *   summary-audit-export-other-environment.json  the environment column of an in-flight check changed  FAIL (row), also for the file that leaves it out
 *   summary-audit-export-array-column.json  its connection id as a list of one    FAIL (row), also for the file that leaves it out
 *   summary-audit-export-shifted-columns.json  the same hashed text cut into other columns  PASS for the file that leaves it out, with a note, never "every count"
 *   summary-audit-export-both-environments.json  a test chain beside the live one  PASS
 *   revocation-summary-position-zero.jwt  signed, a check at position 0          FAIL without --audit
 *   summary-audit-export-late-second-report.json  a second report for a check, stored after the file's chain head  FAIL (names both)
 *   summary-audit-export-late-first-report.json  a first report stored after it    PASS
 *   revocation-summary-orphan-from-start.jwt  held from the chain's first row, a report whose check is gone  PASS (it can be from before the chain) without --audit
 *   summary-audit-export-format-1.json  an export from before outcome reports     refused, exit 2
 *   summary-audit-export-other-middle.json  another row between two that follow each other  FAIL (the link)
 *   summary-audit-export-other-successor.json  the row after the chain head names another one  FAIL (the link)
 *   summary-audit-export-no-such-class.json, -no-such-row-id.json  a report with an HTTP class or a row id the service never writes, all copies alike  FAIL (row)
 *   revocation-summary-many-reasons.jwt  signed, thousands of made-up reasons      FAIL, without comparing them all
 *   revocation-summary-crowded-report.jwt  signed, the check left out has a report, and one position is left for both  FAIL without --audit
 *   summary-audit-export-one-id-twice.json  a row from before the chain under the id of a chained one  FAIL (row)
 *   summary-audit-export-report-on-old-refusal.json  a late report on a refusal from before the chain  FAIL (row)
 *   summary-audit-export-head-id-elsewhere.json  only a row from before the chain, under the chain head's id  FAIL (names both), for the all-pruned file
 *   summary-audit-export-hidden-report.json  a late row whose hashed metadata is a report, its status another  FAIL (row)
 *   revocation-summary-crowded-list.jwt  signed, a list that leaves out a check with no position left after its last row  FAIL without --audit
 *   summary-audit-export-newer.json    an export of a later format_version         PASS, with a warning
 *   revocation-summary-listed-twice.jwt  signed, one check listed at two positions FAIL without --audit
 *   summary-audit-export-filtered.json this connection's rows only                 PASS, with a note
 *   summary-audit-export-late-start.json  the oldest rows are gone                 FAIL (counts), says why
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const writeJson = (name, obj) => fs.writeFileSync(path.join(here, name), JSON.stringify(obj, null, 2) + '\n');
const writeText = (name, s) => fs.writeFileSync(path.join(here, name), s + '\n');

const APP = 'app_fixture';
const CONN = 'conn_fixture0001';
const KID = 'app_fixture_k1';
const VERIFIER = 'https://github.com/PhoenixCo-Founder/agentadmit-verifiers';
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwks = (pub) => {
  const { n, e } = pub.export({ format: 'jwk' });
  return { app_id: APP, keys: [{ kid: KID, kty: 'RSA', n, e, alg: 'RS256', use: 'sig', state: 'active', version: 1, public_key_pem: pub.export({ type: 'spki', format: 'pem' }) }] };
};
function sign(payload) {
  const input = `${b64u(JSON.stringify({ alg: 'RS256', kid: KID, typ: 'agentadmit-revocation-summary+jwt' }))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(crypto.sign('RSA-SHA256', Buffer.from(input), privateKey))}`;
}

// ---- the audit chain: two connections, one revoked at 12:00:10.000 ----
const rows = [];
const time = (sec) => `2026-12-27T12:00:${sec.toFixed(6).padStart(9, '0')}Z`;
function row(sec, status, scope, { conn = CONN, reports = null, outcome = null, upper = false } = {}) {
  const n = rows.length + 1;
  const id = `3000abcd-0000-4000-8000-${String(n).padStart(12, '0')}`;
  const metadata = reports ? { outcome, outcome_for: upper ? reports.id.toUpperCase() : reports.id, status_class: outcome === 'executed' ? '2xx' : outcome === 'failed' ? '5xx' : null } : null;
  const columns = {
    id, chain_seq: 100 + n, app_id: APP, app_user_id: 'user_fixture', connection_id: conn, scope_used: scope,
    endpoint: '/api/notes', method: 'POST', agent_label: 'Coach', purpose: 'Weekly notes',
    user_intent: 'Keep my notes in order\nevery Sunday', status, jti: `jti_${conn}`, granted_event_id: null, environment: 'live',
  };
  const prev = rows.at(-1)?.row_hash ?? null;
  const chain_input = ['v1', ...Object.values(columns).map((v) => v ?? ''), metadata ? JSON.stringify(metadata) : '', time(sec), prev ?? ''].join('\n');
  const r = {
    ...columns, metadata, timestamp: time(sec).replace('Z', '+00:00'), prev_hash: prev, row_hash: sha256hex(chain_input), chain_input,
    outcome: reports ? outcome : status === 'success' ? 'unreported' : null, outcome_for: reports?.id ?? null, status_class: metadata?.status_class ?? null,
  };
  rows.push(r);
  return r;
}
const done = row(1, 'success', 'notes:write');
const doneReport = row(1.5, 'outcome_reported', 'notes:write', { reports: done, outcome: 'executed' });
row(2, 'scope_denied', 'notes:admin');
row(3, 'success', null); // the app named no scope
const openOld = row(4, 'success', 'notes:write');
row(5, 'success', 'notes:write', { conn: 'conn_fixture0002' });
const slow = row(8, 'success', 'notes:write');
const openLast = row(9.9, 'success', 'notes:write');
const refusedNear = row(9.95, 'scope_denied', 'notes:admin'); // before the revoke; of unknown order with two clocks
const flight1 = row(10.000004, 'success', 'notes:write');
const flight2 = row(10.02, 'success', 'notes:write');
const slowReport = row(10.4, 'outcome_reported', 'notes:write', { reports: slow, outcome: 'executed', upper: true });
const flightReport = row(10.5, 'outcome_reported', 'notes:write', { reports: flight1, outcome: 'failed' });
const refused1 = row(11, 'token_revoked', 'notes:write');
const refused2 = row(12, 'token_revoked', 'notes:write');
const refused3 = row(13, 'token_revoked', 'notes:write');
const head = row(14, 'success', 'notes:write', { conn: 'conn_fixture0002' });
const afterFile = row(20, 'token_revoked', 'notes:write'); // stored after the file was made

const page = (list) => ({ format_version: 2, app_id: APP, rows: list, count: list.length, next_cursor: null, verifier: VERIFIER });
writeJson('summary-audit-export.json', page(rows));
writeJson('summary-audit-export-one-refusal.json', page([rows[2]]));
writeJson('summary-audit-export-other-connection.json', page(rows.filter((r) => r.connection_id !== CONN)));
writeJson('summary-audit-export-filtered.json', page(rows.filter((r) => r.connection_id === CONN)));
writeJson('summary-audit-export-late-start.json', page(rows.slice(4)));
writeJson('summary-audit-export-altered.json', page(rows.map((r) => (r === flight2 ? { ...r, connection_id: 'conn_fixture0002' } : r))));

writeJson('summary-audit-export-outcome-copy.json', page(rows.map((r) => (r === doneReport ? { ...r, outcome: 'failed' } : r))));
writeJson('summary-audit-export-no-outcome-column.json', page(rows.map((r) => { if (r !== doneReport) return r; const { outcome: _gone, ...rest } = r; return rest; })));
{
  // Another row at the head's position, whole in itself; it is the other connection's, so no count moves.
  const id = '3000abcd-0000-4000-8000-000000000999';
  const chain_input = head.chain_input.replace(head.id, id);
  writeJson('summary-audit-export-other-head.json', page(rows.slice(0, -1).map((r) => (r === head ? { ...r, id, chain_input, row_hash: sha256hex(chain_input) } : r))));
}
const legacyRow = { ...openOld, id: '3000abcd-0000-4000-8000-000000000000', timestamp: '2026-07-01T12:00:00+00:00', chain_seq: null, environment: null, outcome: null, prev_hash: null, row_hash: null, chain_input: null };
writeJson('summary-audit-export-legacy.json', page([legacyRow, ...rows]));
writeJson('summary-audit-export-unchained-report.json', page([{ ...legacyRow, status: 'outcome_reported', outcome: 'failed', outcome_for: openOld.id, metadata: { outcome: 'failed', outcome_for: openOld.id, status_class: null } }, ...rows]));
// The report on the slow check, written again to speak of another row, its hash made to fit.
const retold = (name, target, connection_id = CONN) => {
  const metadata = { outcome: 'executed', outcome_for: target.id, status_class: '2xx' };
  const chain_input = slowReport.chain_input.replace(JSON.stringify(slowReport.metadata), JSON.stringify(metadata)).replace(`\n${CONN}\n`, `\n${connection_id}\n`);
  writeJson(name, page(rows.map((r) => (r === slowReport ? { ...r, connection_id, metadata, outcome_for: target.id, chain_input, row_hash: sha256hex(chain_input) } : r))));
};
retold('summary-audit-export-two-reports.json', done);
retold('summary-audit-export-self-report.json', slowReport);
retold('summary-audit-export-report-elsewhere.json', done, 'conn_fixture0002');
const flight2As = (columns) => rows.map((r) => (r === flight2 ? { ...r, ...columns } : r));
writeJson('summary-audit-export-other-environment.json', page(flight2As({ environment: 'test' })));
writeJson('summary-audit-export-array-column.json', page(flight2As({ connection_id: [CONN] })));
{
  // A user id with a line break: "user_fixture\nconn_fixture0001" and no
  // connection line of its own reads the same as the row of the connection.
  // The other free text gives up the line break the user id takes.
  const [first, ...more] = flight2.user_intent.split('\n');
  writeJson('summary-audit-export-shifted-columns.json', page(flight2As({
    app_user_id: `${flight2.app_user_id}\n${CONN}`, connection_id: flight2.scope_used, scope_used: flight2.endpoint, endpoint: flight2.method,
    method: flight2.agent_label, agent_label: flight2.purpose, purpose: first, user_intent: more.join('\n'),
  })));
}
{
  // The same first rows on the app's test chain: a chain of its own.
  let prev = null;
  const testRows = rows.slice(5, 6).map((r, i) => {
    const id = r.id.replace('3000abcd', '3000beef');
    const chain_input = [...r.chain_input.replace(r.id, id).replace(`\n${r.chain_seq}\n`, `\n${i + 1}\n`).replace('\nlive\n', '\ntest\n').split('\n').slice(0, -1), prev ?? ''].join('\n');
    const t = { ...r, id, chain_seq: i + 1, environment: 'test', prev_hash: prev, chain_input, row_hash: sha256hex(chain_input) };
    prev = t.row_hash;
    return t;
  });
  writeJson('summary-audit-export-both-environments.json', page([...testRows, ...rows]));
}
// One more row, stored after the file was made: a report on `target`.
const reportedLater = (target, status_class = null) => {
  const metadata = { outcome: 'failed', outcome_for: target.id, status_class };
  const columns = { id: '3000abcd-0000-4000-8000-000000000998', chain_seq: afterFile.chain_seq + 1 };
  const text = slowReport.chain_input.replace(slowReport.id, columns.id).replace(`\n${slowReport.chain_seq}\n`, `\n${columns.chain_seq}\n`)
    .replace(JSON.stringify(slowReport.metadata), JSON.stringify(metadata)).split('\n').slice(0, -2);
  const chain_input = [...text, time(21), afterFile.row_hash].join('\n');
  return page([...rows, { ...slowReport, ...columns, metadata, outcome: 'failed', outcome_for: target.id, status_class, timestamp: time(21).replace('Z', '+00:00'), prev_hash: afterFile.row_hash, row_hash: sha256hex(chain_input), chain_input }]);
};
writeJson('summary-audit-export-late-second-report.json', reportedLater(done));
writeJson('summary-audit-export-late-first-report.json', reportedLater(openOld));
writeJson('summary-audit-export-no-such-class.json', reportedLater(openOld, '9xx'));
{
  // Later rows, whole in themselves: a report on itself under an id in upper
  // case, and a second row that names no earlier one, one position left free.
  const late = reportedLater(openOld);
  const r = late.rows.at(-1);
  const again = (change, columns) => {
    const chain_input = change(r.chain_input);
    return page([...late.rows.slice(0, -1), { ...r, ...columns, chain_input, row_hash: sha256hex(chain_input) }]);
  };
  const id = r.id.toUpperCase();
  writeJson('summary-audit-export-upper-case-id.json', again((t) => t.replace(r.id, id).replace(openOld.id, id), { id, outcome_for: id, metadata: { ...r.metadata, outcome_for: id } }));
  // The head's successor names the row before the head; position 118 is not in the export.
  const passed = afterFile.chain_input.replace(`\n${afterFile.chain_seq}\n`, `\n${afterFile.chain_seq + 1}\n`).replace(afterFile.prev_hash, head.prev_hash);
  writeJson('summary-audit-export-head-passed-over.json', page([...rows.slice(0, -1), { ...afterFile, chain_seq: afterFile.chain_seq + 1, prev_hash: head.prev_hash, chain_input: passed, row_hash: sha256hex(passed) }]));
  writeJson('summary-audit-export-second-first-row.json', again((t) => t.replace(`\n${r.chain_seq}\n`, `\n${r.chain_seq + 1}\n`).replace(r.prev_hash, ''), { chain_seq: r.chain_seq + 1, prev_hash: null }));
}
writeJson('summary-audit-export-legacy-status-class.json', page([{ ...legacyRow, status_class: '2xx' }, ...rows]));
{
  // The report on the slow check speaks of itself, its id written without hyphens; nothing else is wrong.
  const bare = afterFile.id.replaceAll('-', '');
  const selfReport = (id, outcome_for) => {
    const metadata = { outcome: 'executed', outcome_for, status_class: '2xx' };
    const chain_input = afterFile.chain_input.replace(afterFile.id, id).replace('\ntoken_revoked\n', '\noutcome_reported\n').split('\n').map((l, i, all) => (i === all.length - 3 ? JSON.stringify(metadata) : l)).join('\n');
    return page([...rows.slice(0, -1), { ...afterFile, id, status: 'outcome_reported', metadata, outcome: 'executed', outcome_for, status_class: '2xx', chain_input, row_hash: sha256hex(chain_input) }]);
  };
  writeJson('summary-audit-export-self-report-bare.json', selfReport(afterFile.id, bare));
  writeJson('summary-audit-export-self-report-bare-id.json', selfReport(bare, afterFile.id));
}
writeJson('summary-audit-export-no-such-row-id.json', reportedLater({ id: 'row-104' }));
{
  // A row that is whole in itself in the place of another one.
  const instead = (r, change) => { const chain_input = change(r.chain_input); return { ...r, chain_input, row_hash: sha256hex(chain_input) }; };
  writeJson('summary-audit-export-other-middle.json', page(rows.map((r) => (r === refused2 ? { ...instead(r, (t) => t.replace('\nPOST\n', '\nPUT\n')), method: 'PUT' } : r))));
  const wrongPrev = '0'.repeat(64);
  writeJson('summary-audit-export-other-successor.json', page(rows.map((r) => (r === afterFile ? { ...instead(r, (t) => t.replace(r.prev_hash, wrongPrev)), prev_hash: wrongPrev } : r)).filter((r) => r !== head)));
}
writeJson('summary-audit-export-one-id-twice.json', page([{ ...legacyRow, id: done.id }, ...rows]));
{
  const refusal = { ...legacyRow, status: 'scope_denied' };
  const late = reportedLater(refusal);
  writeJson('summary-audit-export-report-on-old-refusal.json', page([refusal, ...late.rows]));
}
writeJson('summary-audit-export-head-id-elsewhere.json', page([{ ...legacyRow, id: head.id }]));
{
  const late = reportedLater(openOld);
  const r = late.rows.at(-1);
  const chain_input = r.chain_input.replace('\noutcome_reported\n', '\nbrand_new\n');
  late.rows[late.rows.length - 1] = { ...r, status: 'brand_new', outcome: null, outcome_for: null, status_class: null, chain_input, row_hash: sha256hex(chain_input) };
  writeJson('summary-audit-export-hidden-report.json', late);
}
writeJson('summary-audit-export-format-1.json', { ...page(rows.map(({ outcome: _o, outcome_for: _f, status_class: _s, ...r }) => r)), format_version: 1 });
writeJson('summary-audit-export-newer.json', { ...page(rows), format_version: 3 });

// ---- the consent trail row of the revoke ----
const trail = (() => {
  const metadata = { bulk: false, reason: null, scopes: ['notes:write'], revoked_by: 'app_api_key', connection_id: CONN, receipt_request_id: 'rrq_FixtureRequestC000000003' };
  const id = '20000000-0000-4000-8000-000000000003';
  const chain_input = ['v1', id, APP, 'user_fixture\nsecond line', 'external_agent', '', 'connection_revoked', 'app', 'live', 'v1', JSON.stringify(metadata), time(10.017), ''].join('\n');
  return { id, app_id: APP, app_user_id: 'user_fixture\nsecond line', caller_class: 'external_agent', scope_group: null, event: 'connection_revoked', actor: 'app', environment: 'live', terms_version: 'v1', metadata, created_at: time(10.017), prev_hash: null, row_hash: sha256hex(chain_input), chain_input };
})();
const ledger = { format_version: 1, app_id: APP, events: [trail], count: 1, next_cursor: null, verifier: VERIFIER };
writeJson('summary-ledger.json', ledger);
writeJson('summary-ledger-other-app.json', { ...ledger, app_id: 'app_other' });

// ---- the file, by hand ----
const ref = (r) => ({ row_id: r.id, chain_seq: r.chain_seq, row_hash: r.row_hash, at: r.chain_input.split('\n').at(-2) });
const entry = (r, report = null) => {
  const { at, ...o } = report ? ref(report) : {};
  return { ...ref(r), scope: r.scope_used, outcome: report ? { reported: report.metadata.outcome, reported_at: at, ...o } : null };
};
const list = (entries, extra = {}) => ({ count: entries.length, listed: entries.length, rows: entries, ...extra });
const { at: _at, ...chain_head } = ref(head);
const claims = {
  type: 'agentadmit.revocation_summary.v1', iss: 'https://agentadmit.com', app_id: APP, connection_id: CONN, environment: 'live',
  made_at: time(15),
  revoke: { revoked_at: '2026-12-27T12:00:10.000Z', revoked_by: 'app_api_key', clock: 'database', trail_row: { row_id: trail.id, row_hash: trail.row_hash, at: trail.created_at }, pending_exchange: false },
  records: { chain_head, held_from: ref(done).at, held_from_is_chain_start: true, unchained_rows: 0, reports_without_check: 0 },
  allowed: {
    outcomes_reported: { executed: 2, failed: 1, unknown: 0 },
    before: {
      count: 5, last: entry(openLast),
      reported_after_revoke: list([entry(slow, slowReport)]),
      reported_order_not_known: 0,
      unresolved: list([entry(openLast), entry(openOld)], { named_no_scope: 1, not_listed_because: null }),
    },
    order_not_known: list([], { unresolved: 0 }),
    at_or_after: list([entry(flight1, flightReport), entry(flight2)], { unresolved: 1 }),
  },
  refused_after: { count: 3, by_reason: [{ reason: 'token_revoked', count: 3, first: ref(refused1), last: ref(refused3) }] },
  refused_order_not_known: { count: 0, by_reason: [] },
  other_rows_after: 0,
  other_rows_order_not_known: 0,
  limits: ['This file shows checks made at this one app. It is not proof that the agent stopped, and it says nothing about other apps.', 'Fixture: the service prints more limits than these two.'],
  iat: 1798372815,
};
const edit = (change) => { const c = structuredClone(claims); change(c); return c; };
const valid = sign(claims);
writeText('revocation-summary-valid.jwt', valid);
writeJson('revocation-summary-answer.json', { connection_id: CONN, revocation_summary: valid });
writeJson('summary-signing-keys.json', jwks(publicKey));
writeText('summary-public-key.pem', publicKey.export({ type: 'spki', format: 'pem' }).trim());
writeJson('summary-signing-keys-wrong-key.json', jwks(other.publicKey));

// The second in-flight check left out, every count made to fit.
const fewer = edit((c) => { c.allowed.at_or_after = list([entry(flight1, flightReport)], { unresolved: 0 }); });
writeText('revocation-summary-fewer-in-flight.jwt', sign(fewer));
{
  const [h, , s] = valid.split('.');
  writeText('revocation-summary-tampered.jwt', `${h}.${b64u(JSON.stringify(fewer))}.${s}`);
}
writeText('revocation-summary-wrong-sum.jwt', sign(edit((c) => { c.allowed.before.unresolved.named_no_scope = 0; })));
writeText('revocation-summary-outcome-totals.jwt', sign(edit((c) => { c.allowed.outcomes_reported = { executed: 3, failed: 0, unknown: 0 }; })));
writeText('revocation-summary-older-refusal.jwt', sign(edit((c) => {
  c.records.held_from = time(11.5);
  c.records.held_from_is_chain_start = false;
  c.allowed.outcomes_reported = { executed: 0, failed: 0, unknown: 0 };
  c.allowed.before = { count: 0, last: null, reported_after_revoke: list([]), reported_order_not_known: 0, unresolved: list([], { named_no_scope: 0, not_listed_because: null }) };
  c.allowed.at_or_after = list([], { unresolved: 0 });
})));
writeText('revocation-summary-crowded-refusals.jwt', sign(edit((c) => { c.refused_after.count = 4; c.refused_after.by_reason[0].count = 4; })));
writeText('revocation-summary-overlapping-refusals.jwt', sign(edit((c) => {
  const middle = ref(refused2);
  c.refused_after.count = 4;
  c.refused_after.by_reason.push({ reason: 'token_expired', count: 1, first: middle, last: middle });
})));
writeText('revocation-summary-crowded-before.jwt', sign(edit((c) => { c.allowed.before.count += 9; c.allowed.before.unresolved.named_no_scope += 9; c.allowed.before.last.chain_seq = 9; c.allowed.before.unresolved.rows = [c.allowed.before.last]; c.allowed.before.unresolved.listed = 1; c.allowed.before.reported_after_revoke.rows = []; c.allowed.before.reported_after_revoke.listed = 0; })));
writeText('revocation-summary-many-reasons.jwt', sign(edit((c) => {
  c.refused_after.by_reason = Array.from({ length: 4000 }, (_, i) => ({ reason: `made_up_${i}`, count: 1, first: ref(refused1), last: ref(refused1) }));
  c.refused_after.count = 4000;
})));
const crowded = (counts, failed) => sign(edit((c) => {
  const only = entry(flight1);
  only.chain_seq = head.chain_seq - 1;
  c.allowed.at_or_after = { listed: 1, rows: [only], ...counts };
  c.allowed.outcomes_reported.failed = failed;
  c.refused_after = { count: 0, by_reason: [] };
}));
writeText('revocation-summary-crowded-list.jwt', crowded({ count: 3, unresolved: 3 }, 0));
writeText('revocation-summary-crowded-report.jwt', crowded({ count: 2, unresolved: 1 }, 1));
writeText('revocation-summary-position-zero.jwt', sign(edit((c) => { c.allowed.at_or_after.rows[0].chain_seq = 0; })));
writeText('revocation-summary-orphan-from-start.jwt', sign(edit((c) => {
  c.records.reports_without_check = 1;
  c.allowed.outcomes_reported.executed = 1;
  c.allowed.before.unresolved.named_no_scope = 2; // the check counted as a second one without a scope
})));
writeText('revocation-summary-no-such-day.jwt', sign(edit((c) => { c.revoke.revoked_at = '2026-02-30T12:00:10.000Z'; })));
// One check at two positions, every count still adding up.
writeText('revocation-summary-listed-twice.jwt', sign(edit((c) => { c.allowed.at_or_after.rows[1].row_id = flight1.id; })));
writeText('revocation-summary-listed-twice-upper-case.jwt', sign(edit((c) => { c.allowed.at_or_after.rows[1].row_id = flight1.id.toUpperCase(); })));
// A grant cancelled before use holds nothing of its own; the second file counts a report all the same.
const cancelled = (reports) => sign(edit((c) => {
  c.revoke.pending_exchange = true;
  c.records.held_from_is_chain_start = false;
  c.records.reports_without_check = reports;
  c.allowed = {
    outcomes_reported: { executed: 0, failed: 0, unknown: 0 },
    before: { count: 0, last: null, reported_after_revoke: list([]), reported_order_not_known: 0, unresolved: list([], { named_no_scope: 0, not_listed_because: null }) },
    order_not_known: list([], { unresolved: 0 }),
    at_or_after: list([], { unresolved: 0 }),
  };
  c.refused_after = { count: 0, by_reason: [] };
}));
writeText('revocation-summary-held-before-first.jwt', sign(edit((c) => { c.records.held_from = time(0); c.records.held_from_is_chain_start = false; })));
writeText('revocation-summary-cancelled.jwt', cancelled(0));
writeText('revocation-summary-cancelled-with-report.jwt', cancelled(1));
// The same revoke, its time from an application clock running behind: rows
// between that time and the trail row's have no known order.
writeText('revocation-summary-two-clocks.jwt', sign(edit((c) => {
  c.revoke.clock = 'application';
  c.revoke.revoked_at = time(9.5);
  c.allowed.before = {
    count: 4, last: entry(slow, slowReport), reported_after_revoke: list([entry(slow, slowReport)]), reported_order_not_known: 0,
    unresolved: list([entry(openOld)], { named_no_scope: 1, not_listed_because: null }),
  };
  c.allowed.order_not_known = list([entry(openLast), entry(flight1, flightReport)], { unresolved: 1 });
  c.allowed.at_or_after = list([entry(flight2)], { unresolved: 1 });
  c.refused_order_not_known = { count: 1, by_reason: [{ reason: 'scope_denied', count: 1, first: ref(refusedNear), last: ref(refusedNear) }] };
})));
// Refused checks filed as rows of an unclassified status.
writeText('revocation-summary-misfiled-refusal.jwt', sign(edit((c) => {
  c.refused_after = { count: 0, by_reason: [] };
  c.other_rows_after = 3;
})));
// Retention deleted every row; the chain's head is kept apart and stays.
writeText('revocation-summary-all-pruned.jwt', sign(edit((c) => {
  c.records.held_from = null;
  c.records.held_from_is_chain_start = null;
  c.allowed = {
    outcomes_reported: { executed: 0, failed: 0, unknown: 0 },
    before: { count: 0, last: null, reported_after_revoke: list([]), reported_order_not_known: 0, unresolved: list([], { named_no_scope: 0, not_listed_because: null }) },
    order_not_known: list([], { unresolved: 0 }),
    at_or_after: list([], { unresolved: 0 }),
  };
  c.refused_after = { count: 0, by_reason: [] };
})));
writeJson('summary-audit-export-empty.json', page([]));
writeJson('summary-audit-export-other-app.json', { ...page([]), app_id: 'app_other' });

if (slowReport.metadata.outcome_for === slowReport.outcome_for) throw new Error('the upper-case report is not spelled differently');
if (doneReport.chain_seq !== 102) throw new Error('row order changed: update the claims');
console.log('revocation-summary fixtures written');
