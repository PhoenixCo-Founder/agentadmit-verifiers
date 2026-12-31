#!/usr/bin/env node
/**
 * verify-consent-evidence.mjs — offline verifier for AgentAdmit verifiable
 * consent evidence (VCE). Plain Node.js crypto, no dependencies, no network.
 *
 * Proves, from the exported record alone, that a user-verified passkey
 * signed a commitment to exactly the recorded parameters: a grant (scopes,
 * duration, purpose, the user's own intent, ceilings), a confirm-each-time
 * action, a relationship or self-consent switch change, a protective
 * boundary change, or an app owner's settings change.
 *
 * Usage:
 *   node verify-consent-evidence.mjs <file.json> [--expect '<json>'] [--rp-id agentadmit.com] [--origin https://agentadmit.com] [--trust trust.json]
 *
 * <file.json> may be any of:
 *   - GET /api/v1/connections/{id}/evidence?include_raw=true  (evidence endpoint body)
 *   - GET /api/v1/consent/export                             (every event carrying evidence is verified)
 *   - a bare evidence object (the `evidence` member itself)
 *   - { rp_id, origin, session: { evidence }, authenticator: { credential_id, public_key } }
 *
 * --expect binds the signed commitment to values you already know (for
 * example the scopes your app recorded). Every key you pass must equal the
 * same key inside the signed preimage.
 *
 * --trust <file.json> supplies one or more authenticator public keys held
 * independently by the auditor, removing the dependency on the public_key
 * field in the export itself. Each entry may carry a credential_id to select
 * the right key when an export contains multiple credentials; if omitted the
 * unscoped keys are tried until a signature verifies. Keys are EC P-256 (ES256) in either COSE b64url or
 * JWK object form. Format:
 *   [{ "credential_id": "...", "public_key": "<COSE b64url>" }]
 *   [{ "public_key": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }]
 * or wrap in { "rp_id", "origin", "authenticators": [...] } to override rp/origin too.
 *
 * Ceiling, stated plainly: this proves what the authenticator signed and
 * that a user-verified ceremony produced the signature over that exact
 * commitment. It cannot prove what the screen rendered, and it is a
 * review-time record, never an enforcement input.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
const file = args.find((a, i) => !a.startsWith('--') && (i === 0 || !args[i - 1].startsWith('--')));
if (!file) { console.error('usage: node verify-consent-evidence.mjs <file.json> [--expect json] [--rp-id id] [--origin url] [--trust trust.json]'); process.exit(2); }
const expected = opt('--expect', null) ? JSON.parse(opt('--expect')) : null;
let RP_ID = opt('--rp-id', null);
let ORIGIN = opt('--origin', null);

const b64u = (s) => Buffer.from(s, 'base64url');
const b64uEnc = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

/** Canonical form of a scope-catalog snapshot (FORMATS.md section 5), built
 *  explicitly in the service's fixed key order so the digest is recomputable
 *  from the exported entries alone. */
function canonicalScopeCatalog(snapshot) {
  const entries = [...snapshot.scopes]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((e) => '{' + [
      `"name":${JSON.stringify(e.name)}`,
      `"registered":${e.registered ? 'true' : 'false'}`,
      `"description":${JSON.stringify(e.description ?? null)}`,
      `"category":${JSON.stringify(e.category ?? null)}`,
      `"confirm_each_time":${JSON.stringify(e.confirm_each_time ?? null)}`,
      `"endpoint_map_sha256":${JSON.stringify(e.endpoint_map_sha256 ?? null)}`,
    ].join(',') + '}');
  return `{"v":${snapshot.v ?? 1},"scopes":[${entries.join(',')}]}`;
}
const scopeCatalogDigest = (snapshot) => sha256(Buffer.from(canonicalScopeCatalog(snapshot), 'utf8')).toString('hex');

// --- minimal CBOR decoder (maps, arrays, byte/text strings, ints, negatives, simple values) ---
function cbor(buf) {
  let i = 0;
  const readLen = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[i++];
    if (ai === 25) { const v = buf.readUInt16BE(i); i += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(i); i += 4; return v; }
    throw new Error('cbor: unsupported length');
  };
  const item = () => {
    const b = buf[i++]; const major = b >> 5; const ai = b & 31;
    if (major === 0) return readLen(ai);
    if (major === 1) return -1 - readLen(ai);
    if (major === 2) { const n = readLen(ai); const v = buf.subarray(i, i + n); i += n; return v; }
    if (major === 3) { const n = readLen(ai); const v = buf.subarray(i, i + n).toString('utf8'); i += n; return v; }
    if (major === 4) { const n = readLen(ai); const a = []; for (let k = 0; k < n; k++) a.push(item()); return a; }
    if (major === 5) { const n = readLen(ai); const m = new Map(); for (let k = 0; k < n; k++) { const key = item(); m.set(key, item()); } return m; }
    if (major === 7) { if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null; }
    throw new Error(`cbor: unsupported major ${major}`);
  };
  return item();
}

// Parse --trust file (after cbor/b64u are defined)
// Format: array or { rp_id?, origin?, authenticators: [] }
// Each entry: { credential_id?, public_key: <COSE b64url string | JWK object> }
let trustAuthenticators = null;
const trustArg = opt('--trust', null);
if (args.includes('--trust') && (!trustArg || trustArg.startsWith('--'))) {
  console.error('--trust requires a file path'); process.exit(2);
}
if (trustArg) {
  const raw = JSON.parse(fs.readFileSync(trustArg, 'utf8'));
  const entries = Array.isArray(raw) ? raw : (raw.authenticators ?? []);
  if (!Array.isArray(entries) || entries.length === 0) { console.error(`--trust: no authenticators found in ${trustArg}`); process.exit(2); }
  if (!Array.isArray(raw)) {
    if (raw.rp_id && RP_ID === null) RP_ID = raw.rp_id;
    if (raw.origin && ORIGIN === null) ORIGIN = raw.origin;
  }
  trustAuthenticators = entries.map((e, idx) => {
    const pk = Object.prototype.hasOwnProperty.call(e, 'public_key') ? e.public_key : e;
    let x, y, keyObj;
    if (typeof pk === 'string') {
      let coseMap;
      try { coseMap = cbor(b64u(pk)); } catch (err) { throw new Error(`--trust entry [${idx}]: COSE parse error: ${err.message}`); }
      const kty = coseMap.get(1), alg = coseMap.get(3), crv = coseMap.get(-1);
      x = coseMap.get(-2); y = coseMap.get(-3);
      if (kty !== 2 || crv !== 1 || alg !== -7) throw new Error(`--trust entry [${idx}]: expected EC2/P-256/ES256, got kty=${kty} crv=${crv} alg=${alg}`);
    } else if (pk && typeof pk === 'object' && pk.kty === 'EC' && pk.crv === 'P-256' && (!pk.alg || pk.alg === 'ES256') && !pk.d) {
      x = b64u(pk.x); y = b64u(pk.y);
    } else {
      throw new Error(`--trust entry [${idx}]: public_key must be a COSE b64url string or a JWK object`);
    }
    try { keyObj = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64uEnc(x), y: b64uEnc(y) }, format: 'jwk' }); }
    catch (err) { throw new Error(`--trust entry [${idx}]: key import failed: ${err.message}`); }
    return { credential_id: e.credential_id ?? null, keyObj, x: Buffer.from(x), y: Buffer.from(y) };
  });
}

// The first version of each commitment that carries `nonce`: 32 random bytes
// from the service's generator, as 64 lower-case hex characters. Every later
// version carries one too; no earlier version does. (Action commitments keep
// two versions side by side, chosen by content: v3 follows v1, v4 follows v2.)
const FIRST_NONCE_VERSION = { consent_grant: 7, action_confirmation: 3, relationship_consent: 2, self_consent: 2, protective_boundaries: 2, owner_setting: 2 };

/** Empty string when `nonce` is there exactly when the version says so and
 *  has its one form, else what is wrong. */
function nonceProblem(pre, firstVersion) {
  if (!Number.isInteger(pre.v) || pre.v < 1) return 'the version is not a positive integer';
  if (pre.v < firstVersion) return 'nonce' in pre ? `v${pre.v} has no nonce` : '';
  if (!('nonce' in pre)) return `v${pre.v} requires a nonce`;
  return typeof pre.nonce === 'string' && /^[0-9a-f]{64}$/.test(pre.nonce) ? '' : 'nonce is not 64 lower-case hex characters';
}

/** Verify one evidence object. Returns [ok, name, detail][] */
function verifyEvidence(ev, ctx = {}) {
  const results = [];
  const check = (name, ok, detail = '') => results.push([Boolean(ok), name, detail]);
  const resp = ev.response ?? {};
  const preimage = ev.commitment_preimage;
  check('commitment_preimage present (not the legacy random-challenge path)', typeof preimage === 'string' && preimage.length > 0);
  let pre = null; try { pre = JSON.parse(preimage); } catch { pre = null; }
  // A grant has no kind member; every other commitment names its kind as a string.
  const kind = typeof pre?.kind === 'string' ? pre.kind : (pre && pre.kind === undefined && 'scopes' in pre ? 'consent_grant' : 'unknown');
  check('preimage parses; kind + version', pre !== null, pre ? `kind=${kind} v=${pre.v}` : 'unparseable');
  if (pre && pre.kind !== undefined) check('kind is a string', typeof pre.kind === 'string', JSON.stringify(pre.kind));
  // An action commitment's version follows its content: v1 and v3 name no
  // amount; v2 (since December 20, 2026) and v4 name the amount and currency
  // the app reported and the payee key (a string, or null when the app named
  // none). v3 and v4 are v1 and v2 with a nonce.
  // The values are the app's strings as sent. The signature proves the
  // passkey signed what the app reported, not that it is what was charged.
  if (pre && kind === 'action_confirmation') {
    const moneyKeys = ['amount', 'currency', 'payee'];
    const shapeOk = pre.v === 1 || pre.v === 3
      ? moneyKeys.every((k) => !(k in pre))
      : (pre.v === 2 || pre.v === 4) && typeof pre.amount === 'string' && typeof pre.currency === 'string' && 'payee' in pre && (pre.payee === null || typeof pre.payee === 'string');
    check('action commitment shape matches its version (v1, v3: no amount; v2, v4: amount, currency, payee)', shapeOk, `v=${pre.v}`);
  }
  // The nonce makes the challenge unpredictable to anyone who knows the other
  // values. Its randomness cannot be read from one record: this checks that a
  // version which promises a nonce carries one in the documented form.
  if (pre && Object.hasOwn(FIRST_NONCE_VERSION, kind)) {
    const problem = nonceProblem(pre, FIRST_NONCE_VERSION[kind]);
    check('nonce matches the commitment version', problem === '', problem || ('nonce' in pre ? '32 bytes' : `v${pre.v}: written before nonces`));
  }
  if (ctx.sessionPreimage !== undefined) check('evidence preimage == stored commitment preimage', preimage === ctx.sessionPreimage);
  if (ctx.commitmentSha256) check('commitment.sha256 == SHA-256(preimage)', sha256(Buffer.from(preimage ?? '', 'utf8')).toString('hex') === ctx.commitmentSha256);
  if (expected && pre) {
    const bad = Object.keys(expected).filter((k) => JSON.stringify(pre[k]) !== JSON.stringify(expected[k]));
    check('preimage binds every --expect field', bad.length === 0, bad.length ? `mismatch: ${bad.join(', ')}` : `${Object.keys(expected).length} fields bound`);
  }
  // v4 grant commitments bind catalog_digest: SHA-256 of the canonical
  // scope-catalog snapshot (what each granted scope's description, category,
  // confirm flag and endpoint-map hash were at grant time). When the record
  // supplies the entries, recompute and compare: a description edited after
  // the ceremony no longer matches what the authenticator signed.
  if (pre && typeof pre.catalog_digest === 'string') {
    const cat = ctx.scopeCatalog;
    if (cat && Array.isArray(cat.scopes)) {
      const recomputed = scopeCatalogDigest(cat);
      check('catalog_digest == SHA-256(canonical scope-catalog snapshot)', recomputed === pre.catalog_digest, `${cat.scopes.length} scope entr${cat.scopes.length === 1 ? 'y' : 'ies'}`);
      if (typeof cat.digest === 'string') check('scope_catalog.digest matches the recomputed digest', cat.digest === recomputed);
    } else {
      check('catalog_digest present; entries not supplied, descriptions not checked (evidence endpoint: include_raw=true)', true, 'informational');
    }
  }
  // v5 grant commitments bind designated_agent: the agent the user named for
  // the grant on the consent page ({agent_id, name}). When the record carries
  // a designation, it must be the one the authenticator signed. This proves
  // what the user declared; it is not a verified identity of the agent.
  if (pre && pre.designated_agent && typeof pre.designated_agent === 'object') {
    const signed = pre.designated_agent;
    const rec = ctx.designatedAgent;
    if (rec && typeof rec === 'object') {
      check('designated_agent in the record == the one the authenticator signed', rec.name === signed.name && (rec.agent_id ?? null) === (signed.agent_id ?? null), `signed: ${JSON.stringify(signed.name)} (declared by the user)`);
    } else {
      check('designated_agent signed; record supplied none to compare', true, `signed: ${JSON.stringify(signed.name)} (informational)`);
    }
  } else if (pre && ctx.designatedAgent && typeof ctx.designatedAgent === 'object' && kind === 'consent_grant') {
    check('record carries a designated_agent the commitment does not bind (pre-v5 ceremony)', true, 'informational: declared on the consent page, not signed');
  }
  // v6 grant commitments also bind designated_model: the AI model family the
  // user said the agent mainly uses ({model_id, name}), or null when they
  // named none. Declared at grant time; the agent may use other models later.
  if (pre && 'designated_model' in pre) {
    const signedModel = pre.designated_model;
    const recModel = ctx.designatedAgent && typeof ctx.designatedAgent === 'object' ? (ctx.designatedAgent.model ?? null) : undefined;
    if (recModel !== undefined) {
      const same = signedModel === null ? recModel === null : (recModel !== null && recModel.name === signedModel.name && (recModel.model_id ?? null) === (signedModel.model_id ?? null));
      check('designated model in the record == the one the authenticator signed', same, signedModel ? `signed: ${JSON.stringify(signedModel.name)} (declared by the user)` : 'signed: no model named');
    } else if (signedModel) {
      check('designated_model signed; record supplied none to compare', true, `signed: ${JSON.stringify(signedModel.name)} (informational)`);
    }
  }
  const challenge = b64uEnc(sha256(Buffer.from(preimage ?? '', 'utf8')));
  check('challenge == base64url(SHA-256(preimage))', challenge === ev.challenge);
  let clientData = null;
  try { clientData = JSON.parse(b64u(resp.clientDataJSON).toString('utf8')); } catch { clientData = null; }
  check('clientDataJSON parses', clientData !== null);
  check('clientDataJSON.challenge == committed challenge', clientData?.challenge === challenge);
  check('clientDataJSON.origin == expected origin', clientData?.origin === ORIGIN, clientData?.origin ?? '');
  if (ev.ceremony === 'registration' && resp.attestationObject && !resp.signature) {
    if (trustAuthenticators) check('trusted verification requires an assertion signature', false);
    // Legacy v1 record where the enrollment itself was the evidence. The
    // challenge is bound inside clientDataJSON, but with attestation format
    // 'none' nothing signs it: structure is checkable, a signature is not.
    check('clientDataJSON.type == webauthn.create (legacy registration-only evidence)', clientData?.type === 'webauthn.create', clientData?.type ?? '');
    let fmt = null;
    try {
      const att = cbor(b64u(resp.attestationObject));
      fmt = att.get('fmt'); const regAuth = att.get('authData');
      check('attestationObject.authData.rpIdHash == SHA-256(rpId)', regAuth.subarray(0, 32).equals(sha256(Buffer.from(RP_ID, 'utf8'))), RP_ID);
      const rf = regAuth[32];
      check('flags: user present (UP)', (rf & 0x01) === 0x01);
      check('flags: user verified (UV)', (rf & 0x04) === 0x04);
      check('evidence.uv recorded true', ev.uv === true);
      const credIdLen = regAuth.readUInt16BE(53); const credId = regAuth.subarray(55, 55 + credIdLen);
      check('attested credential id == evidence.credential_id', b64uEnc(credId) === ev.credential_id);
      const cosePub = regAuth.subarray(55 + credIdLen);
      check('attested COSE public key == evidence.public_key', b64uEnc(cosePub) === ev.public_key);
      const cose = cbor(cosePub);
      check('COSE key: EC2 (kty=2), P-256 (crv=1), ES256 (alg=-7)', cose.get(1) === 2 && cose.get(-1) === 1 && cose.get(3) === -7);
    } catch (e) { check('attestationObject parses', false, String(e.message)); }
    check(`NOTE: no assertion signature in this record (attestation format ${fmt}); legacy registration-only evidence is structurally bound to the commitment, not signed over it`, true);
    return { results, kind, pre, legacyRegistration: true };
  }
  check('clientDataJSON.type == webauthn.get (assertion)', clientData?.type === 'webauthn.get', clientData?.type ?? '');
  const authData = resp.authenticatorData ? b64u(resp.authenticatorData) : Buffer.alloc(0);
  check('authenticatorData present (>= 37 bytes)', authData.length >= 37, `${authData.length} bytes`);
  check('authenticatorData.rpIdHash == SHA-256(rpId)', authData.length >= 32 && authData.subarray(0, 32).equals(sha256(Buffer.from(RP_ID, 'utf8'))), RP_ID);
  const flags = authData[32] ?? 0;
  check('flags: user present (UP)', (flags & 0x01) === 0x01);
  check('flags: user verified (UV)', (flags & 0x04) === 0x04);
  check('evidence.uv recorded true', ev.uv === true);
  let cose = null; try { cose = cbor(b64u(ev.public_key)); } catch { cose = null; }
  const kty = cose?.get(1), alg = cose?.get(3), crv = cose?.get(-1), x = cose?.get(-2), y = cose?.get(-3);
  check('COSE key: EC2 (kty=2), P-256 (crv=1), ES256 (alg=-7)', kty === 2 && crv === 1 && alg === -7, `kty=${kty} crv=${crv} alg=${alg}`);
  if (ctx.enrolled) {
    check('evidence.public_key == enrolled authenticator key', ev.public_key === ctx.enrolled.public_key);
    check('evidence.credential_id == enrolled credential', ev.credential_id === ctx.enrolled.credential_id);
  }
  let verifyKey;
  if (ctx.trust) {
    const tx = ctx.trust.x, ty = ctx.trust.y;
    const coordsMatch = x && y && tx && ty && Buffer.from(x).equals(tx) && Buffer.from(y).equals(ty);
    check('evidence.public_key x,y == auditor-supplied trusted key', coordsMatch);
    verifyKey = ctx.trust.keyObj;
  } else {
    try { verifyKey = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64uEnc(x), y: b64uEnc(y) }, format: 'jwk' }); }
    catch { verifyKey = null; }
  }
  let sigOk = false;
  try {
    const signed = Buffer.concat([authData, sha256(b64u(resp.clientDataJSON))]);
    sigOk = verifyKey !== null && crypto.verify('sha256', signed, { key: verifyKey, dsaEncoding: 'der' }, b64u(resp.signature));
  } catch { sigOk = false; }
  const sigLabel = ctx.trust ? 'ECDSA P-256 signature verifies with the auditor-supplied trusted key' : 'ECDSA P-256 signature verifies with the recorded public key';
  check(sigLabel, sigOk);
  if (ev.registration) {
    let rcd = null; try { rcd = JSON.parse(b64u(ev.registration.response.clientDataJSON).toString('utf8')); } catch { rcd = null; }
    check('registration clientDataJSON: type webauthn.create, same challenge + origin', rcd?.type === 'webauthn.create' && rcd?.challenge === challenge && rcd?.origin === ORIGIN);
    try {
      const att = cbor(b64u(ev.registration.response.attestationObject));
      const fmt = att.get('fmt'); const regAuth = att.get('authData');
      const credIdLen = regAuth.readUInt16BE(53); const credId = regAuth.subarray(55, 55 + credIdLen);
      check('registration attestationObject: credential id + rpIdHash match', b64uEnc(credId) === ev.credential_id && regAuth.subarray(0, 32).equals(sha256(Buffer.from(RP_ID, 'utf8'))), `fmt=${fmt}`);
    } catch (e) { check('registration attestationObject parses', false, String(e.message)); }
    check('ceremony recorded as registration_then_authentication', ev.ceremony === 'registration_then_authentication', ev.ceremony ?? '');
  }
  if (ev.v === 2) {
    const a = ev.assurance ?? {};
    const consistent =
      (a.policy === 'consumer' || a.policy === 'trusted') &&
      ['user_verified_unattested', 'attested_unverified', 'trusted_attestation'].includes(a.authenticator) &&
      (a.policy !== 'trusted' || a.authenticator === 'trusted_attestation');
    check('assurance record internally consistent (policy vs authenticator tier)', consistent, JSON.stringify(a));
    if (a.authenticator === 'user_verified_unattested') check('assurance honestly labeled: consumer tier, unattested authenticator', a.attestation_format === null || a.attestation_format === 'none');
  } else {
    check('legacy v1 evidence (no assurance record; treat as consumer tier)', ev.v === 1, `v=${ev.v}`);
  }
  return { results, kind, pre };
}

const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
// Relying party: explicit flags win, then a bundle that declares its own rp_id/origin
// (private rigs, previews), then the hosted service.
RP_ID = RP_ID ?? doc?.rp_id ?? 'agentadmit.com';
ORIGIN = ORIGIN ?? doc?.origin ?? 'https://agentadmit.com';
console.log(`relying party: rp_id=${RP_ID} origin=${ORIGIN}`);
const targets = [];
if (Array.isArray(doc?.rows)) { console.error('This is a per-call audit export. Use verify_audit_chain.py for the chain; audit rows carry no passkey evidence.'); process.exit(2); }
if (Array.isArray(doc?.events)) {
  // connection_granted events carry the grant-time scope-catalog snapshot;
  // pair it with the ceremony evidence of the same connection.
  const catalogs = new Map();
  const designations = new Map();
  for (const e of doc.events) {
    const cat = e?.metadata?.scope_catalog;
    if (e?.event === 'connection_granted' && cat && Array.isArray(cat.scopes) && e?.metadata?.connection_id) catalogs.set(e.metadata.connection_id, cat);
    const des = e?.metadata?.designated_agent;
    if (e?.event === 'connection_granted' && des && typeof des === 'object' && e?.metadata?.connection_id) designations.set(e.metadata.connection_id, des);
  }
  for (const e of doc.events) {
    const ev = e?.metadata?.evidence;
    if (ev && typeof ev === 'object') {
      const cat = e?.metadata?.connection_id ? catalogs.get(e.metadata.connection_id) : undefined;
      const des = e?.metadata?.connection_id ? designations.get(e.metadata.connection_id) : undefined;
      targets.push({ label: `${e.event} ${e.id ?? ''}`.trim(), ev, ctx: { ...(cat ? { scopeCatalog: cat } : {}), ...(des ? { designatedAgent: des } : {}) } });
    }
  }
  if (targets.length === 0) { console.error('No events with metadata.evidence in this export (only hosted ceremonies produce evidence).'); process.exit(2); }
} else if (doc?.session?.evidence) {
  targets.push({ label: 'bundle', ev: doc.session.evidence, ctx: { sessionPreimage: doc.session.commitment_preimage, enrolled: doc.authenticator } });
} else if (doc?.evidence && doc?.tier !== undefined) {
  if (doc.tier !== 'hosted_vce') { console.error(`Evidence tier is "${doc.tier}", not hosted_vce: no independently verifiable evidence exists for this record (reason: ${doc.reason ?? 'n/a'}).`); process.exit(2); }
  targets.push({ label: `connection ${doc.connection_id}`, ev: doc.evidence, ctx: { sessionPreimage: doc.commitment?.preimage, commitmentSha256: doc.commitment?.sha256, scopeCatalog: doc.scope_catalog ?? undefined, designatedAgent: doc.designated_agent ?? undefined } });
} else if (doc?.evidence?.response && doc?.commitment_preimage !== undefined) {
  targets.push({ label: 'evidence', ev: doc.evidence, ctx: { sessionPreimage: doc.commitment_preimage } });
} else if (doc?.response && doc?.challenge) {
  targets.push({ label: 'evidence', ev: doc, ctx: {} });
} else {
  console.error('Unrecognized input. Pass an evidence endpoint body (include_raw=true), a consent export, or a bare evidence object.');
  process.exit(2);
}

let allPass = true;
let anyLegacy = false;
if (trustAuthenticators) console.log(`trust: ${trustAuthenticators.length} auditor-supplied authenticator key(s) loaded from ${trustArg}`);
for (const t of targets) {
  let verification;
  if (trustAuthenticators) {
    const candidates = trustAuthenticators.filter((a) => !a.credential_id || a.credential_id === t.ev.credential_id);
    const attempts = candidates.map((trust) => verifyEvidence(t.ev, { ...t.ctx, trust }));
    verification = attempts.find((v) => v.results.every((r) => r[0])) ?? attempts[0];
    if (!verification) {
      console.log(`FAIL  no trusted key for credential ${t.ev.credential_id}`);
      allPass = false;
      continue;
    }
  } else {
    verification = verifyEvidence(t.ev, t.ctx);
  }
  const { results, kind, pre, legacyRegistration } = verification;
  if (legacyRegistration) anyLegacy = true;
  const pass = results.filter((r) => r[0]).length;
  console.log(`== ${t.label}  (${kind})`);
  for (const [ok, name, detail] of results) console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`);
  const allOk = pass === results.length;
  if (pre) {
    // "signed" only when every check passed on an assertion record; otherwise
    // these are the values the record holds, nothing more.
    const proven = allOk && !legacyRegistration;
    const shown = Object.fromEntries(Object.entries(pre).filter(([k]) => !['v', 'kind'].includes(k)));
    console.log(proven ? 'signed commitment:' : 'commitment in the record (NOT proven signed):', JSON.stringify(shown));
    if (kind === 'action_confirmation' && (pre.v === 2 || pre.v === 4)) {
      const money = `amount=${JSON.stringify(pre.amount)} currency=${JSON.stringify(pre.currency)} payee=${JSON.stringify(pre.payee)}`;
      console.log(proven
        ? `INFO  amount, currency and payee signed as the app reported them: ${money} (compare with --expect)`
        : `INFO  amount, currency and payee as recorded, NOT proven signed (a check failed or the record carries no assertion signature): ${money}`);
    }
  }
  console.log(`${pass}/${results.length} ${allOk ? 'PASS' : 'FAIL'}\n`);
  if (!allOk) allPass = false;
}
if (allPass && anyLegacy) console.log(`EVIDENCE CHECKED - ${targets.length} record(s); at least one is legacy registration-only evidence (commitment-bound, unsigned)`);
else console.log(allPass ? `EVIDENCE VALID - ${targets.length} ceremony record(s) verified offline` : 'EVIDENCE INVALID - at least one check failed');
process.exit(allPass ? 0 : 1);
