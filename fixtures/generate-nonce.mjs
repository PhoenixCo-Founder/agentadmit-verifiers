#!/usr/bin/env node
/**
 * Regenerates the fixtures of commitments that carry a nonce, with a fresh
 * synthetic passkey. Nothing here comes from a real AgentAdmit account.
 *
 *   node fixtures/generate-nonce.mjs
 *
 *   evidence-nonce.json          verify-consent-evidence.mjs PASS (one record per kind, both action versions)
 *   evidence-nonce-missing.json  verify-consent-evidence.mjs FAIL (a validly signed v7 grant without its nonce)
 *
 * The evidence sits in the events shape of a consent export; the rows are not
 * chained, so these files are for the evidence verifier only.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const RP_ID = 'agentadmit.com';
const ORIGIN = 'https://agentadmit.com';
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

/** A synthetic passkey. `sign` answers the evidence object a user-verified
 *  assertion over `preimage` would leave. */
export function passkey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  // COSE EC2 key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(jwk.x, 'base64url'),
    Buffer.from([0x22, 0x58, 0x20]), Buffer.from(jwk.y, 'base64url'),
  ]);
  const credentialId = b64u(crypto.randomBytes(16));
  let counter = 0;
  const sign = (preimage) => {
    const challenge = b64u(sha256(Buffer.from(preimage, 'utf8')));
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: ORIGIN, crossOrigin: false }), 'utf8');
    const authData = Buffer.alloc(37);
    sha256(Buffer.from(RP_ID, 'utf8')).copy(authData, 0);
    authData[32] = 0x05; // UP | UV
    authData.writeUInt32BE(++counter, 33);
    const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), { key: privateKey, dsaEncoding: 'der' });
    return {
      v: 2, ceremony: 'authentication',
      assurance: { policy: 'consumer', authenticator: 'user_verified_unattested', attestation_format: null, aaguid: null },
      credential_id: credentialId, public_key: b64u(cose), challenge, commitment_preimage: preimage,
      response: { clientDataJSON: b64u(clientData), authenticatorData: b64u(authData), signature: b64u(signature) },
      uv: true, verified_at: '2026-12-31T08:00:30.000Z',
    };
  };
  return { sign };
}

/** One commitment of every kind, keys in the documented order. */
export function commitments() {
  const end = (n) => ({ session_id: `sess_fixture000${n}`, nonce: crypto.randomBytes(32).toString('hex'), issued_at: '2026-12-31T08:00:00.000Z' });
  const user = { app_id: 'app_fixture', app_user_id: 'user_fixture' };
  const change = [{ caller_class: 'in_app_ai', scope_group: null, granted: true }];
  const action = {
    app_id: 'app_fixture', connection_id: 'conn_fixture0001', app_user_id: 'user_fixture',
    scope: 'manage:subscription', method: 'POST', endpoint: '/api/subscribe',
    request_digest: sha256('{"package_id":"pk_fixture"}').toString('hex'), summary: 'Subscribe to Alex, monthly coaching',
  };
  return {
    grant: {
      v: 7, ...user, scopes: ['read:profile', 'read:workouts'], duration: '30d', purpose: 'Weekly training summary',
      user_intent: null, bounds: null, catalog_digest: null,
      designated_agent: { agent_id: 'agt_fixture00001', name: 'Coach Assistant' }, designated_model: null, ...end(1),
    },
    action: { v: 3, kind: 'action_confirmation', ...action, ...end(2) },
    action_money: { v: 4, kind: 'action_confirmation', ...action, amount: '50.00', currency: 'USD', payee: null, ...end(3) },
    relationship: {
      v: 2, kind: 'relationship_consent', app_id: 'app_fixture', subject_user_id: 'user_fixture', grantee_user_id: 'user_fixture2',
      relationship_type: 'trainer', grantee_label: 'Alex', relationship_label: 'your trainer', changes: change, ...end(4),
    },
    self: { v: 2, kind: 'self_consent', ...user, environment: 'live', app_label: 'Fixture App', changes: change, ...end(5) },
    boundaries: {
      v: 2, kind: 'protective_boundaries', app_id: 'app_fixture', connection_id: 'conn_fixture0001', app_user_id: 'user_fixture',
      actor_kind: 'end_user', changes: [{
        alert_type: 'high_volume', enabled: true, threshold_value: 100, threshold_window_minutes: 60, threshold_rate_per_minute: null,
        stale_days: null, kill_switch_enabled: false, kill_switch_threshold_value: null, kill_switch_threshold_window_minutes: null,
      }], ...end(6),
    },
    owner_setting: { v: 2, kind: 'owner_setting', ...user, actor_kind: 'app_owner', setting: 'presence_at_grant', from: true, to: false, ...end(7) },
  };
}

export const exportOf = (evidences) => ({
  format_version: 1, app_id: 'app_fixture',
  events: evidences.map((evidence, i) => ({ id: `20000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`, event: 'presence_verified', metadata: { evidence } })),
  count: evidences.length, next_cursor: null,
});

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { sign } = passkey();
  const all = commitments();
  const write = (name, obj) => fs.writeFileSync(path.join(here, name), JSON.stringify(obj, null, 2) + '\n');
  write('evidence-nonce.json', exportOf(Object.values(all).map((c) => sign(JSON.stringify(c)))));
  const { nonce, ...without } = all.grant;
  write('evidence-nonce-missing.json', exportOf([sign(JSON.stringify(without))]));
  console.log('nonce fixtures regenerated with a fresh synthetic passkey');
}
