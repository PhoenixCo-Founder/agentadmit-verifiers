# AgentAdmit verifiers

Offline, dependency-free verifiers for the records the [AgentAdmit](https://agentadmit.com) hosted service exports: the tamper-evident consent trail, the tamper-evident per-call audit trail, and verifiable consent evidence (a user-verified passkey signature over a commitment to exactly what was approved).

They exist so that an auditor, a customer's security team, or anyone holding an export can check it **without trusting AgentAdmit**. Nothing here calls the network. Nothing here needs an AgentAdmit account. Every check is also written out in plain language in [FORMATS.md](FORMATS.md) so you can re-implement it in your own tooling; these scripts are the reference, not the only way.

| Verifier | Input | Proves |
| --- | --- | --- |
| `verify_consent_chain.py` | `GET /api/v1/consent/export` | Every decision event on the consent trail is intact, in order, and continuous from genesis, and the columns listed in [FORMATS.md](FORMATS.md) say what the hashed text says. A deleted, altered, or reordered event breaks a fingerprint or the link after it. |
| `verify_audit_chain.py` | `GET /api/v1/audit/export` | Every verified call in the per-call audit trail is intact, ordered, and continuous, and the columns listed in [FORMATS.md](FORMATS.md) say what the hashed text says; a first row that points into pruned history is reported as an anchor, not a failure. |
| `verify-consent-evidence.mjs` | `GET /api/v1/connections/{id}/evidence?include_raw=true`, a consent export, or a bare evidence object | A user-verified WebAuthn ceremony (Face ID, Touch ID, Windows Hello, a security key) signed a commitment to the exact recorded parameters: a grant, a confirm-each-time action, a consent-switch change, a protective-boundary change, or an app owner's settings change. |
| `verify-revocation-receipt.mjs` | A revoke answer (`POST /api/v1/revoke`, single or bulk), the `.jwt` file the hosted review step saves, plus the app's public keys from `GET /api/v1/apps/{app_id}/signing-keys` and optionally a consent export | The app's signing key signed this record of when the app revoked the agent's access, and (with `--ledger`) the record points at that `connection_revoked` row of the consent trail, whose hash is recomputed. |
| `verify-revocation-summary.mjs` | `GET /api/v1/connections/{id}/revocation-summary` or the `.jwt` file the dashboard saves, plus the app's public keys, and optionally an audit export and a consent export | The app's signing key signed this summary of the app's check records around a revoke, and (with `--audit`) every count and listed row of the audit chain in it equals what the export given holds. When no row was held any more, no count can be confirmed, and the line beside `PASS` says so. |

## Run

Python 3.8+ and Node.js 18+; standard library only, with one exception: checking a signed chain-head anchor (`verify_audit_chain.py --verify-anchor`), and so the full self-test, needs the Python package `cryptography`.

```bash
# consent trail
curl --fail-with-body -sS 'https://agentadmit.com/api/v1/consent/export?environment=live&format=json&limit=1000' \
  -H "Authorization: Bearer $AGENTADMIT_API_KEY" -o consent-export.json &&
python3 verify_consent_chain.py consent-export.json

# per-call audit trail
curl --fail-with-body -sS 'https://agentadmit.com/api/v1/audit/export?environment=live&format=json&limit=1000' \
  -H "Authorization: Bearer $AGENTADMIT_API_KEY" -o audit-export.json &&
python3 verify_audit_chain.py audit-export.json

# passkey evidence for one connection, bound to values you already hold
curl -s 'https://agentadmit.com/api/v1/connections/conn_.../evidence?include_raw=true' \
  -H "Authorization: Bearer $AGENTADMIT_API_KEY" -o evidence.json
node verify-consent-evidence.mjs evidence.json --expect '{"scopes":["read:profile"],"duration":"30d"}'

# every ceremony recorded in a consent export
node verify-consent-evidence.mjs consent-export.json

# a revocation receipt (no sign-in needed for the keys)
curl -s 'https://agentadmit.com/api/v1/apps/app_.../signing-keys' -o signing-keys.json
node verify-revocation-receipt.mjs agentadmit-revocation-conn_....jwt --keys signing-keys.json --expect '{"connection_id":"conn_..."}'
# the app owner can also tie it to the consent trail
node verify-revocation-receipt.mjs revoke-answer.json --keys signing-keys.json --ledger consent-export.json

# a revocation summary, every row recounted from the audit export (one --audit per page);
# take the export after the summary: rows stored after the file was made are left out
curl --fail-with-body -sS 'https://agentadmit.com/api/v1/connections/conn_.../revocation-summary' \
  -H "Authorization: Bearer $AGENTADMIT_API_KEY" -o summary.json &&
curl --fail-with-body -sS 'https://agentadmit.com/api/v1/audit/export?environment=live&format=json&limit=1000' \
  -H "Authorization: Bearer $AGENTADMIT_API_KEY" -o audit-export.json &&
node verify-revocation-summary.mjs summary.json --keys signing-keys.json --audit audit-export.json
```

When the summary's `revoke.trail_row` carries a `row_hash`, the app owner can also check the revoke's own row: add `--ledger consent-export.json` to the last command.

`--ledger` needs a hashed row to compare with. A summary whose `revoke.trail_row` is null, or has a null `row_hash` (a revoke from before the consent trail was chained), fails with it and is checked without it.

Both exports take the app's API key, or the app owner's dashboard session with `app_id=app_...` added. A Test Mode key reads only the test records: ask with `environment=test` (any other value answers `test_key_export_restricted`). Check the summary of a Test Mode connection against a test export, and the summary of a live connection against a live one.

An answer of the service can hold at most 4.5 MB; a page over that is answered with HTTP 500 and no rows. `limit` goes up to 10,000, but rows with long texts reach that size sooner: 1,000 is what these commands ask for, and a smaller number helps when a page still fails.

Exports are paginated: while `next_cursor` is not null, ask again with `cursor=` set to it. `verify-revocation-summary.mjs` takes `--audit` once per page. Everywhere else, join the pages' lists in export order into one JSON document (the page bodies one after another are not JSON), for example with `jq`:

```bash
# list is rows for the audit export, events for the consent export; stops when a page is an error answer or the last one is missing
jq -s --arg list rows 'if all(.[]; (.[$list] | type) == "array") and ([.[] | [.app_id, .format_version]] | unique | length) == 1 and (.[-1] | has("next_cursor") and .next_cursor == null)
  then (map(.[$list]) | add) as $all | .[0] + { ($list): $all, count: ($all | length), next_cursor: null }
  else error("not one complete export") end' audit-page-1.json audit-page-2.json > audit-export.json
```

A chained row left out in the middle shows as a break in the chain at the next row. Rows without a hash (section 2 of FORMATS.md names them) and a missing end do not show, so check that the last page's `next_cursor` is null (the command above does).

For continuity checks export the whole app/environment segment for your window; the `connection_id` and `app_user_id` filters intentionally skip interleaved rows and will look like gaps.

Exit codes: `0` valid, `1` a check failed, `2` the input was not a recognized export.

Relying party: the checks pin the WebAuthn origin and rpId to the hosted service (`https://agentadmit.com`). A bundle that declares its own `rp_id`/`origin` (a preview or private deployment) is checked against those, and `--rp-id` / `--origin` override both.

Legacy records: evidence written before authenticator assurance tiers shipped (`v: 1`, `ceremony: registration`) contains a commitment-bound enrollment but no assertion signature. The verifier checks its structure, says so plainly, and exits `0` with `EVIDENCE CHECKED` rather than `EVIDENCE VALID`.

## Self-test

```bash
./run-fixtures.sh
```

`fixtures/` holds synthetic exports and evidence generated by `fixtures/generate.mjs` with a throwaway P-256 key. The matrix includes deliberately broken fixtures (a deleted row, an altered row, format-2 outcome copies that no longer match hash-covered metadata, a commitment edited after signing, and a scope description edited after the ceremony) that must fail. Regenerate with `node fixtures/generate.mjs`. The commitments that carry a nonce have their own generator, `node fixtures/generate-nonce.mjs`, and `node test-nonce.mjs` changes the nonce one way at a time in every kind. The revocation-receipt fixtures (a throwaway RSA key; a payload edited after signing, another key under the same `kid`, a receipt replayed for another connection, a revoke row edited in the export, a receipt pointing at another connection's row, a signed JWT without the receipt type) come from `node fixtures/generate-revocation-receipt.mjs`. The revocation-summary fixtures (among them a signed file that leaves out one check that was under way when the revoke landed, which passes alone and fails against the export) come from `node fixtures/generate-revocation-summary.mjs`. `python3 fixtures/sweep-chain-columns.py`, part of the self-test, changes every column of every row of the audit and consent exports one at a time and leaves the hashed text alone: each change must be refused on the row itself (with `--audit` or `--consent` it does the same on about 25 entries spread over an export of your own). `node fixtures/sweep-revocation-summary.mjs`, part of it too, changes every column of every export row and every claim of the file one at a time (the few changes no check can see are named with their reasons in its source); `node fixtures/sweep-revocation-receipt.mjs` does the same for a receipt, the single and bulk answers and the revoke's own row; `node fixtures/random-revocation-summary.mjs`, also part of it, works out the summaries of 400 small random histories from their plain rows and checks that each passes: alone, against its export, and against an export filtered to the one connection.

## What is independent here

The consent and audit chain verifiers recompute SHA-256 fingerprints from the exported chain inputs and compare every column listed in FORMATS.md with them; a column they do not know is named in a note, not compared. The hashed text is the same for null and an empty text, so that one change is not seen. They contain no knowledge of the AgentAdmit service or its database, and they work on any export copy held outside the service.

The consent evidence verifier (`verify-consent-evidence.mjs`) applies WebAuthn assertion verification: it checks that a user-verified passkey signed a commitment to the exact recorded parameters. By default it uses the authenticator public key carried in the export (`evidence.public_key`), which means verification trusts the export for that field.

**To remove that dependency**, supply your own copy of the authenticator public key with `--trust <file.json>`. A trust file is a JSON array (or object) you create from your own enrollment records, kept in your own secure store independently of the export under review. The auditor is responsible for authenticating that enrollment record. When `--trust` is provided, the verifier checks that `evidence.public_key` matches your trusted key and uses your key for the ECDSA P-256 signature check. Only auditor-supplied keys are used for the signature check. An explicit `credential_id` limits a key to that credential; unscoped keys are tried until one verifies. A missing file argument, an unmatched credential, or unsigned legacy registration evidence fails trusted verification. JWK keys must specify EC P-256 (and ES256 if `alg` is present).

The revocation-receipt and revocation-summary verifiers check an RSA signature by the app's key. The key set comes from the service (`/signing-keys`), so the checks trust the service to say which key belongs to the app. Saving the key set when the file is handed over keeps that answer: a later change of the key set is then visible, but the first answer still came from the service. To remove the dependency, take the key from a source you authenticate yourself, such as the app owner's own records (`--public-key` takes one PEM).

The relying party (rpId and origin) can also be supplied independently via `--rp-id` / `--origin` or inside the trust file, removing any dependency on the defaults carried in the export.

## What a pass means, and what it does not

- **Tamper-evident, never tamper-proof.** A self-consistent export proves that nothing inside it was deleted, altered, or reordered. It cannot prove completeness, and an operator who rewrites and re-chains history is caught only by comparing exports taken at different times. Keep exports outside the operational database.
- **Evidence proves what was signed.** A valid evidence record proves that a user-verified authenticator signed a commitment to these recorded parameters, at the hosted origin, for the hosted relying party. No cryptography can prove what a screen rendered. Treat evidence as a review-time record, never an enforcement input.
- **A revocation receipt is a record of the revoke, not proof the agent stopped.** It proves when the app revoked the agent's access. A call already past verification when the revoke landed still finishes.
- **A revocation summary counts checks, not actions.** It shows what this app's records hold around a revoke. An outcome is what the app reported; an unresolved check may or may not have been carried out; nothing in it says that the agent stopped. Without `--audit` a pass says who signed the file, not that its counts are right.
- **Records are not authority.** An export or an evidence bundle never authorizes a new action. Every allow is a live check against the current grant.
- **Consumer tier is labeled.** Evidence carries an `assurance` record. `user_verified_unattested` means a phone or synced passkey; `trusted_attestation` means a hardware key whose attestation was validated against the FIDO Metadata Service. The verifier reports the tier; it does not upgrade it.

## Formats and versioning

Export bodies carry `format_version`. Additive fields never bump it; a renamed, removed, or re-defined field does. The two chain verifiers and `verify-revocation-summary.mjs` print the version of an export they were given and warn when it is newer than they understand. Field tables and the exact commitment layouts are in [FORMATS.md](FORMATS.md).

## Keeping these in sync with the service

These scripts are the published copy of the verifiers the AgentAdmit test suite runs against synthetic chains. Before publication they were also run against real hosted ceremonies from the AgentAdmit and TrainerTracer production records (a grant, a confirm-each-time action, and a legacy v1 record) and passed every check. A change to an export format lands here in the same release, with a `format_version` bump when the change is not additive.

## License

MIT, with a scope notice: the license covers this verifier code only. The verifiers read exported records and apply standard SHA-256, ECDSA P-256, and WebAuthn checks; they do not implement the AgentAdmit authorization method, and the license grants no rights under AgentAdmit LLC's pending patents or to the AgentAdmit marks. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).

Questions or a record that fails: security@agentadmit.com.
