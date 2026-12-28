#!/usr/bin/env node
/**
 * Regenerates the revocation-receipt fixtures (FORMATS.md section 7) with
 * fresh synthetic material. Nothing here comes from a real AgentAdmit
 * account: the RSA key is generated on the spot, identifiers are
 * placeholders, and chain inputs are assembled the way the service's
 * database trigger assembles them. Kept apart from generate.mjs so that
 * regenerating these does not rewrite every other fixture.
 *
 *   node fixtures/generate-revocation-receipt.mjs
 *
 * Fixture matrix (verify-revocation-receipt.mjs):
 *   revocation-receipt-valid.jwt + signing-keys.json + revocation-ledger.json   PASS
 *   revocation-receipt-valid.jwt + revocation-public-key.pem                      PASS (one PEM key)
 *   revocation-answer-bulk.json (two connections, --expect selects one)          PASS
 *   revocation-answer-bulk-mislabelled.json  one receipt under two connections   FAIL (names both)
 *   revocation-answer-bulk-doubled.json  one entry twice, the other missing        FAIL (names the missing one)
 *   revocation-answer-bulk-partial.json  one receipt, one documented reason       PASS (names the one without)
 *   revocation-answer-bulk-no-receipt-field.json  an entry with neither            FAIL
 *   revocation-answer-mixed.json      a single answer and a bulk answer in one   FAIL
 *   revocation-answer-bulk-one-named.json  two receipts, one connection named     FAIL (names the other)
 *   revocation-receipt-tampered.jwt   payload edited after signing                FAIL (signature)
 *   signing-keys-wrong-key.json       another key under the same kid              FAIL (signature)
 *   revocation-receipt-valid.jwt --expect another connection (a replayed record) FAIL (--expect)
 *   revocation-ledger-other-app.json   the same events in an export that names another app   FAIL (names the app)
 *   revocation-ledger-altered.json    the revoke row's chain_input edited         FAIL (row hash)
 *   revocation-receipt-other-row.jwt  signed, but names another connection's row  FAIL (ledger connection id)
 *   revocation-receipt-no-typ.jwt     signed JWT without the receipt typ          FAIL (typ)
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
const KID = 'app_fixture_k1';
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function jwks(pub, kid) {
  const jwk = pub.export({ format: 'jwk' });
  return { app_id: APP, keys: [{ kid, kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', use: 'sig', state: 'active', version: 1, public_key_pem: pub.export({ type: 'spki', format: 'pem' }) }] };
}

function sign(payload, header = { alg: 'RS256', kid: KID, typ: 'agentadmit-revocation-receipt+jwt' }) {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(crypto.sign('RSA-SHA256', Buffer.from(input), privateKey))}`;
}

// ---- a consent trail with two connection_revoked rows ----
const events = [];
let prev = null;
function revokeRow(id, connectionId, requestId, createdAt, user = 'user_fixture') {
  const metadata = {
    connection_id: connectionId, scopes: ['read:profile', 'read:workouts'], agent_label: 'Coach',
    designated_agent: { v: 1, agent_id: null, name: 'Coach Assistant', source: 'user_declared' },
    purpose: 'Weekly training summary', user_intent: 'Summarize my workouts every Sunday', reason: null,
    bulk: false, revoked_by: 'app_api_key', receipt_request_id: requestId,
  };
  const chain_input = ['v1', id, APP, user, 'external_agent', '', 'connection_revoked', 'revoke_api', 'live', 'v1', JSON.stringify(metadata), createdAt, prev ?? ''].join('\n');
  const row = { id, app_id: APP, app_user_id: user, caller_class: 'external_agent', scope_group: null, event: 'connection_revoked', actor: 'revoke_api', environment: 'live', terms_version: 'v1', metadata, created_at: createdAt, prev_hash: prev, row_hash: sha256hex(chain_input), chain_input };
  prev = row.row_hash;
  events.push(row);
  return row;
}
const reqA = 'rrq_FixtureRequestA000000001';
const reqB = 'rrq_FixtureRequestB000000002';
const rowA = revokeRow('20000000-0000-4000-8000-000000000001', 'conn_fixture0001', reqA, '2026-12-15T21:00:00.000000Z');
const rowB = revokeRow('20000000-0000-4000-8000-000000000002', 'conn_fixture0002', reqB, '2026-12-15T21:00:00.000000Z', 'user_fixture\nsecond line');
const ledgerDoc = { format_version: 1, app_id: APP, events, count: events.length, next_cursor: null, verifier: 'https://github.com/PhoenixCo-Founder/agentadmit-verifiers' };

const claimsFor = (row, connectionId, requestId) => ({
  type: 'agentadmit.revocation_receipt.v1', iss: 'https://agentadmit.com', app_id: APP,
  connection_id: connectionId, revoked_at: '2026-12-15T21:00:00.000Z', revoked_by: 'app_api_key',
  environment: 'live', request_id: requestId, request_id_in_ledger: true,
  ledger_event_id: row.id, ledger_row_hash: row.row_hash, pending_exchange: false, iat: 1797454800,
});

const valid = sign(claimsFor(rowA, 'conn_fixture0001', reqA));
writeText('revocation-receipt-valid.jwt', valid);
writeJson('signing-keys.json', jwks(publicKey, KID));
writeText('revocation-public-key.pem', publicKey.export({ type: 'spki', format: 'pem' }).trim());
writeJson('signing-keys-wrong-key.json', jwks(other.publicKey, KID));
writeJson('revocation-ledger.json', ledgerDoc);
writeJson('revocation-ledger-other-app.json', { ...ledgerDoc, app_id: 'app_other' });

writeJson('revocation-answer-bulk-mislabelled.json', {
  ok: true, revoked_count: 2, connection_ids: ['conn_fixture0001', 'conn_fixture0002'], revoked_at: '2026-12-15T21:00:00.000Z', tokens_revoked: true,
  revocation_receipts: ['conn_fixture0001', 'conn_fixture0002'].map((connection_id) => ({ connection_id, revocation_receipt: valid })),
});
writeJson('revocation-answer-bulk-doubled.json', {
  ok: true, revoked_count: 2, connection_ids: ['conn_fixture0001', 'conn_fixture0002'], revoked_at: '2026-12-15T21:00:00.000Z', tokens_revoked: true,
  revocation_receipts: [1, 2].map(() => ({ connection_id: 'conn_fixture0001', revocation_receipt: valid })),
});
const bulk = {
  ok: true, revoked_count: 2, connection_ids: ['conn_fixture0001', 'conn_fixture0002'], revoked_at: '2026-12-15T21:00:00.000Z', tokens_revoked: true,
  revocation_receipts: [
    { connection_id: 'conn_fixture0001', revocation_receipt: valid },
    { connection_id: 'conn_fixture0002', revocation_receipt: sign(claimsFor(rowB, 'conn_fixture0002', reqB)) },
  ],
};
writeJson('revocation-answer-bulk.json', bulk);
const second = (entry) => ({ ...bulk, revocation_receipts: [bulk.revocation_receipts[0], { connection_id: 'conn_fixture0002', ...entry }] });
writeJson('revocation-answer-bulk-partial.json', second({ revocation_receipt: null, revocation_receipt_unavailable: 'ledger_write_failed' }));
writeJson('revocation-answer-bulk-no-receipt-field.json', second({}));
writeJson('revocation-answer-mixed.json', { ...JSON.parse(fs.readFileSync(path.join(here, 'revocation-answer-bulk-doubled.json'), 'utf8')), revocation_receipt: valid });
writeJson('revocation-answer-bulk-one-named.json', { ...bulk, revoked_count: 1, connection_ids: ['conn_fixture0001'] });

// Payload edited after signing: the time moved one hour later.
{
  const [h, , s] = valid.split('.');
  const edited = { ...claimsFor(rowA, 'conn_fixture0001', reqA), revoked_at: '2026-12-15T22:00:00.000Z' };
  writeText('revocation-receipt-tampered.jwt', `${h}.${b64u(JSON.stringify(edited))}.${s}`);
}
// The revoke row edited in the export after the fact.
{
  const altered = JSON.parse(JSON.stringify(ledgerDoc));
  altered.events[0].chain_input = altered.events[0].chain_input.replace('2026-12-15T21:00:00.000000Z', '2026-12-15T23:00:00.000000Z');
  writeJson('revocation-ledger-altered.json', altered);
}
// Properly signed, but claims connection 1 while pointing at connection 2's row.
writeText('revocation-receipt-other-row.jwt', sign(claimsFor(rowB, 'conn_fixture0001', reqB)));
// Properly signed JWT without the receipt typ (what an access token looks like).
writeText('revocation-receipt-no-typ.jwt', sign(claimsFor(rowA, 'conn_fixture0001', reqA), { alg: 'RS256', kid: KID }));

console.log('revocation-receipt fixtures written');
