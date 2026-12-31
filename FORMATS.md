# Export and evidence formats

This file is the contract the verifiers implement. If you would rather not run our code, everything needed to re-implement each check is here.

`format_version` is carried on every JSON export body (and as `X-Export-Format-Version` on CSV responses). Current: **2** for the per-call audit export and **1** for the consent export. Additive fields never bump the version. A renamed, removed, or re-defined field, or a change to how `chain_input` is assembled, does.

## 1. Per-call audit export (`GET /api/v1/audit/export`)

Body: `{ format_version, app_id, rows[], count, next_cursor, verifier }`. CSV uses the same columns, one row per line, continuation in `X-Next-Cursor`.

Each row is one verified call. Fields:

| Field | Meaning |
| --- | --- |
| `id` | Row id. |
| `chain_seq` | Position in the chain for this `(app_id, environment)`. Strictly increasing. NULL on pre-chain legacy rows. |
| `app_id`, `app_user_id`, `connection_id` | The app, the pseudonymous user, and the agent connection. |
| `scope_used`, `endpoint`, `method` | What the call exercised (endpoint and method as declared by the app, may be null). |
| `agent_label`, `purpose`, `user_intent` | Agent label chosen by the user; the app's declared purpose; the user's own stated intent. Review-time context. |
| `status` | `success`, `test`, `scope_denied`, `bound_exceeded`, `consent_denied`, `consent_unavailable`, `confirmation_required`, `outcome_reported` and others: the list is not closed. Section 8 names the statuses that are refusals. |
| `jti` | The access token identifier the call carried. |
| `granted_event_id` | The consent-trail event the call relied on, when known. |
| `environment` | `live` or `test`. |
| `metadata` | JSON or null: what else the service recorded about the call. |
| `outcome`, `outcome_for`, `status_class` | Format 2 only. On `outcome_reported` rows, the app-reported result (`executed`, `failed`, or `unknown`), the source audit row id it reports on, and optional HTTP class (`1xx`..`5xx` or null). These copies must match the hash-covered `metadata` object (`outcome_for` without regard to upper and lower case: the hashed text keeps the app's spelling). Non-outcome rows must not carry reported outcome values. |
| `timestamp` | Database server time at insert (UTC, microseconds). |
| `prev_hash` | `row_hash` of the previous chained row in the same chain, or NULL at genesis. Non-NULL on the first exported row means the chain continues from rows outside this export (an anchor). |
| `row_hash` | `hex(SHA-256(chain_input))`. |
| `chain_input` | The exact string that was hashed: the row's content, its timestamp, and `prev_hash`, newline-joined in a fixed field order. Hash the string as exported; do not build it anew from the columns to hash it. Check 7 compares the columns with it. |

Checks:

1. **Integrity.** For every row with a non-NULL `row_hash`: `hex(SHA-256(utf8(chain_input))) == row_hash`.
2. **Order.** Within one `(app_id, environment)`, `chain_seq` strictly increases in export order.
3. **Continuity.** Within one chain, each row's `prev_hash` equals the previous chained row's `row_hash`.
4. **Anchor.** The first exported row of a chain may carry a non-NULL `prev_hash`. Report it; do not fail. Rows are pruned oldest-first by the retention window, so the anchor points at pruned history or at rows before your `from` bound.
5. **Legacy.** Rows with NULL `row_hash` predate the chain. Report them; fail only if one appears after its chain has started.
6. **Outcome binding.** Format 2 outcome rows are chained as their own rows. The verifier checks that `outcome`, `outcome_for`, and `status_class` match the values in hash-covered `metadata`, that the outcome row has `status = outcome_reported`, and that non-outcome rows do not carry outcome copies.
7. **Columns.** The hash covers `chain_input`; people read the columns. For every row with a `row_hash`, the exported columns must rebuild the start of `chain_input` exactly, and `metadata`, `timestamp` and `prev_hash` must equal its last three parts (section 8, "Comparing the columns with `chain_input`"). Every row has every column, a null one too: each a text or null, `chain_seq` a whole number from 1 or null, `metadata` JSON. An export of format 1 has no `outcome`, `outcome_for` and `status_class`; when one row has one of them, all rows have all three. A row without a `row_hash` carries no other chain field, and stands before every chained row of its app. Every row is of the app the export names. A column that is not in the table above (a later addition keeps the format version) is named in a note: nothing compares it, so nothing is proven about it.

Numbers in `metadata` are compared by their exact value (`1.0` is `1`, `true` is not). The service sends a number as JavaScript prints it: rounded to 64-bit floating point and written with the fewest digits that read back as the same (`9007199254740993` is sent as `9007199254740992`, `1000000000000000128` as `1000000000000000100`). That spelling of the hashed number is right in the export too, no other. A name given twice in one object is refused.

What check 7 cannot tell apart, because the hashed text is the same: null and an empty text (`environment`: null and `unknown`). `outcome` null and `unreported` both say that nothing was reported. Nothing proves the content of a row without a hash. A chained row whose free text holds a line break is counted in a note: its hashed text is intact, but the same text could be cut into other columns.

## 2. Consent export (`GET /api/v1/consent/export`)

Body: `{ format_version, app_id, events[], count, next_cursor, verifier }`.

Event types: `granted`, `revoked`, `connection_granted`, `connection_revoked`, `presence_verified`, `presence_verified_action`, `policy_updated`, `scope_catalog_changed` (section 5), `agent_catalog_changed` (section 6), and the relationship and self-consent switch events, plus the evaluation events `evaluated_allow` and `evaluated_deny`.

| Field | Meaning |
| --- | --- |
| `id`, `app_id`, `app_user_id`, `environment` | Identity of the event. |
| `caller_class`, `scope_group` | Which caller class and scope group the decision concerned. |
| `event`, `actor` | What happened, and the name the service gives to who or what acted, for example `user`, `app`, `dashboard`, `app_api`, `consent_page`, `hosted_ceremony`, `revoke_api`, `kill_switch`, `exchange`. The list is not closed. |
| `terms_version` | Terms shown at the time. |
| `metadata` | Event payload: scopes, agent label, purpose, intent, connection id, and for `presence_verified*` events an `evidence` object (section 3). `connection_granted` events recorded since October 30, 2026 also carry `scope_catalog` and `scope_catalog_digest` (section 5). |
| `created_at` | Database server time. |
| `prev_hash`, `row_hash`, `chain_input` | As in section 1. NULL on evaluation events and pre-chain legacy rows. |

**App-level events.** `scope_catalog_changed` and `agent_catalog_changed` record a change the application owner made, not a decision about one user's data. On these two events:

- `app_user_id` is null.
- `actor` is `user` when the change came from the owner's signed-in dashboard session and `app` when it came through the application's API key. Here `user` means the application owner, not an end user of the application. `agent_catalog_changed` carries `user`, because the agent-list routes accept a dashboard session only.
- `caller_class` is written as `external_agent` and `scope_group` is null. The column cannot be empty, the value carries no meaning on these events, and a reader should ignore it.

Checks:

1. **Integrity.** `hex(SHA-256(utf8(chain_input))) == row_hash` for every chained event.
2. **Continuity.** Within one `(app_id, environment)`, each chained event's `prev_hash` equals the previous chained event's `row_hash`.
3. **Genesis.** The first chained event of each chain has `prev_hash` NULL. Decision events are never pruned, so a consent chain always starts at genesis.
4. **Unchained by design.** `evaluated_allow` and `evaluated_deny` are never chained (they age out under retention). Any other event unchained after its chain has started is a failure.
5. **Columns.** As check 7 of section 1. `chain_input` starts with these values, each followed by a newline: `v1`, `id`, `app_id`, `app_user_id`, `caller_class`, `scope_group`, `event`, `actor`, `environment`, `terms_version`; a null is an empty text. After them come exactly three more parts, separated by newlines: the metadata as JSON text (empty for null), `created_at` in UTC with microseconds, and `prev_hash` (empty for null). `id`, `app_id`, `caller_class`, `event`, `actor` and `environment` are written by the service and never hold a line break.

## 3. Verifiable consent evidence

Produced by every hosted passkey ceremony. Found in `presence_verified*` events (`metadata.evidence`) and returned by `GET /api/v1/connections/{id}/evidence?include_raw=true` (`evidence`, with `commitment.preimage` and `commitment.sha256` alongside, and `scope_catalog` when the grant recorded one; section 5).

| Field | Meaning |
| --- | --- |
| `v` | Evidence record version: `1` (legacy, no assurance record) or `2`. |
| `ceremony` | `authentication`, or `registration_then_authentication` when a new credential was enrolled and then immediately signed the same commitment. Legacy v1 records may carry `registration` alone: the enrollment's `clientDataJSON` binds the challenge, but with attestation format `none` nothing signs it, so such a record is commitment-bound and unsigned. |
| `assurance` (v2) | `{ policy: consumer \| trusted, authenticator: user_verified_unattested \| attested_unverified \| trusted_attestation, attestation_format, aaguid }`. `trusted` policy requires `trusted_attestation`. |
| `credential_id`, `public_key` | The authenticator credential and its COSE public key (base64url CBOR; EC2 / P-256 / ES256). |
| `commitment_preimage` | The canonical string that was committed to (section 4). |
| `challenge` | `base64url(SHA-256(utf8(commitment_preimage)))`. |
| `response` | The WebAuthn assertion: `clientDataJSON`, `authenticatorData`, `signature` (all base64url). |
| `registration` | Present only for `registration_then_authentication`: the enrollment `clientDataJSON` and `attestationObject`. |
| `uv`, `verified_at` | User-verification flag as recorded, and the server time. |

Checks (standard WebAuthn assertion verification, with the challenge pinned to the commitment):

1. `challenge == base64url(SHA-256(commitment_preimage))`.
2. Decode `clientDataJSON`: `type == "webauthn.get"`, `challenge` equals step 1, `origin == "https://agentadmit.com"`.
3. Decode `authenticatorData`: first 32 bytes equal `SHA-256("agentadmit.com")`; flag bits UP (0x01) and UV (0x04) are set; `uv` is recorded `true`.
4. Decode the COSE key: `kty=2, crv=1, alg=-7`. Verify the ECDSA P-256 / SHA-256 signature over `authenticatorData || SHA-256(clientDataJSON)`.
5. If `registration` is present: its `clientDataJSON` has `type == "webauthn.create"` with the same challenge and origin, and the attested credential id and rpIdHash match.
6. The `assurance` record is internally consistent, and the tier is reported, never upgraded.
7. Optionally bind the parsed preimage to values you already hold (`--expect`).
8. If the preimage carries `catalog_digest` and the record supplies the scope-catalog entries, `catalog_digest == hex(SHA-256(canonical snapshot))` (section 5). Without the entries the verifier reports the check as informational, not passed.
9. The preimage carries `nonce`, 64 lower-case hex characters, exactly when its kind and version say so (section 4). One record cannot show that the bytes were random; the check is that they are there and signed.
10. If the preimage carries `designated_agent` and the record supplies one, the record's `agent_id` and `name` equal the signed ones (section 6). Without a record value the verifier reports the signed name as informational.

## 4. Commitment preimages

Each preimage is a JSON object serialized by the service in a fixed key order (never re-serialize it; hash the string as exported). The `v` key is the preimage version; `kind` names the ceremony (absent on grant commitments).

| Kind | Keys, in order |
| --- | --- |
| grant (no `kind`) | `v`(7), `app_id`, `app_user_id`, `scopes` (sorted), `duration`, `purpose`, `user_intent`, `bounds`, `catalog_digest`, `designated_agent`, `designated_model`, `session_id`, `nonce`, `issued_at`. v1 lacks `user_intent`; v1 and v2 lack `bounds`; v1 to v3 lack `catalog_digest`; v1 to v4 lack `designated_agent`; v1 to v5 lack `designated_model`; v1 to v6 lack `nonce`. |
| `action_confirmation` | `v`(3 or 4), `kind`, `app_id`, `connection_id`, `app_user_id`, `scope`, `method`, `endpoint`, `request_digest`, `summary`, `amount`, `currency`, `payee`, `session_id`, `nonce`, `issued_at`. The version follows the content: v4 when the app reported an amount and a currency (`payee` is then present as a key, `null` when the app named none), v3 otherwise; v3 lacks `amount`, `currency` and `payee`. v2 and v1 are v4 and v3 without `nonce`. |
| `relationship_consent` | `v`(2), `kind`, `app_id`, `subject_user_id`, `grantee_user_id`, `relationship_type`, `grantee_label`, `relationship_label`, `changes[]`, `session_id`, `nonce`, `issued_at`. v1 lacks `nonce`. |
| `self_consent` | `v`(2), `kind`, `app_id`, `app_user_id`, `environment`, `app_label`, `changes[]`, `session_id`, `nonce`, `issued_at`. v1 lacks `nonce`. |
| `protective_boundaries` | `v`(2), `kind`, `app_id`, `connection_id`, `app_user_id`, `actor_kind`, `changes[]`, `session_id`, `nonce`, `issued_at`. v1 lacks `nonce`. |
| `owner_setting` | `v`(2), `kind`, `app_id`, `app_user_id`, `actor_kind` (`app_owner`), `setting`, `from`, `to`, `session_id`, `nonce`, `issued_at`. v1 lacks `nonce`. A webhook address in `from` or `to` is written as `sha256:` and the hex SHA-256 of the address. |

`nonce` is 32 bytes from the service's random generator, new for every commitment, as 64 lower-case hex characters. Because the challenge is the hash of the preimage, a person who knows every other value still cannot compute the challenge in advance. Records written before the nonce was added carry the earlier versions and verify as they always did.

A grant commitment binds the scopes, the duration, the app's declared purpose, the user's own words, the user's chosen call ceilings, (v4) the digest of the scope-catalog snapshot, (v5) the agent app the user named for the grant, and (v6) the AI model family the user said that agent mainly uses, when they named one. An action commitment binds the scope, HTTP method, endpoint, a digest of the request body computed by the app, and the summary the human saw; a v2 or v4 action commitment also binds the amount, the ISO 4217 currency code and the payee the app reported, which the hosted confirm page shows above the summary. They are the app's strings as sent: the amount is the one the app reports, and the verifier proves the signature covers that report, not that it matches what was charged. What the digest covers is the app's declaration; the verifier proves the signature is over that declaration.

## 5. Scope-catalog snapshot

A grant binds scope names. What a name meant at the grant moment (the description shown on the consent page, its category, whether it was confirm-each-time, and its endpoint map) lives in the application's mutable scope catalog. Since October 30, 2026 the hosted service freezes the catalog entries of the granted scopes at grant time and records them with the grant.

Where it appears:

- `connection_granted` events: `metadata.scope_catalog` (the snapshot) and `metadata.scope_catalog_digest`.
- `GET /api/v1/connections/{id}/evidence`: `scope_catalog` with `digest`, `scope_count`, `unregistered_at_grant` (names the catalog did not carry at grant time), `bound_in_commitment` (true when a hosted ceremony's v4 commitment carries this snapshot's digest), and with `include_raw=true` the `scopes` entries.
- v4 grant commitments: `catalog_digest`.

Snapshot shape: `{ v: 1, scopes: [ { name, registered, description, category, confirm_each_time, endpoint_map_sha256 } ] }`. `registered: false` marks a granted name the catalog did not carry at the time; its other fields are then null. `endpoint_map_sha256` is `hex(SHA-256(JSON of the stored endpoint map))` or null.

Canonical form, which the digest is computed over: compact JSON, UTF-8, `{"v":1,"scopes":[...]}` with the entries sorted by `name` and each entry's keys in exactly the order `name, registered, description, category, confirm_each_time, endpoint_map_sha256`, every absent value written as `null`. `catalog_digest = hex(SHA-256(utf8(canonical)))`. The verifier rebuilds this string from the exported entries; it never hashes the entries as re-serialized by a JSON library.

Catalog changes after a grant are their own chained event, `scope_catalog_changed` (actor `user` from the dashboard or `app` through an API key; `app_user_id` null). Its `metadata` carries `changes[]` (`name`, `change`: `edited` or `deleted`, `fields_changed[]`, `before_digest`, `after_digest`, each a single-entry digest in the canonical form above), `affected_active_connections` (count at the time of the change) and `affected_connection_ids` (up to 100). The evidence endpoint reports `scope_catalog.drifted_since_grant`, `changed_scopes[]` and `current_digest` by comparing the frozen snapshot with the catalog as it reads at request time; `drifted_since_grant` is null when the catalog could not be read. A change event never alters a grant: it records that the meaning moved while grants were live.

Check: when a v4 commitment and the entries are both present, the recomputed digest equals `catalog_digest`. A description edited after the ceremony fails this check (`fixtures/evidence-catalog-description-edited.json`). The ceiling is unchanged: the digest covers the catalog entries the server rendered at grant time, not what the user's screen displayed. Review-time record only.

## 6. Agent designation

A connection has its own identifier (`connection_id`). Which agent the connection is for is stated by the user: since November 5, 2026 the hosted consent page asks "Which agent is this for?" before any token exists. The user picks an entry from the application's agent catalog or types a name.

The designation is `{ "agent_id": <catalog id or null>, "name": <string, 1 to 80 characters> }`. In stored records it also carries `"v": 1` and `"source": "user_declared"`.

Where it appears:

- `connection_granted` events: `metadata.designated_agent`, next to `metadata.agent_label` (what the agent reported about itself at exchange) and `metadata.agent_label_match` (`match`, `differs`, or null).
- `connection_revoked` events: `metadata.designated_agent`.
- `GET /api/v1/connections/{id}/evidence`: `designated_agent` with `agent_id`, `name`, `source`, `bound_in_commitment` (true when a hosted ceremony's v5 commitment carries this exact designation), `agent_reported_label` and `agent_label_match`.
- v5 grant commitments: `designated_agent`, serialized as `{"agent_id":<json>,"name":<json>}` in that key order, between `catalog_digest` and `session_id`.

What a pass means: the user's authenticator signed a commitment that names this agent. It does not prove which software received or used the credential, and it is not a verified identity of the agent. A grant made without a passkey ceremony records the designation without a signature. Records from before November 5, 2026 carry none.

### Agent app and model family (since v6)

An agent app (for example OpenClaw) is not the model it runs. Since the same day the consent page asks two questions: which agent app the grant is for (required) and which AI model family that app mainly uses (optional). `designated_agent` carries the app; the model is `designated_agent.model` in records (`{ "model_id": <catalog id or null>, "name": <string> }`, or null) and `designated_model` in v6 commitments, serialized as `{"model_id":<json>,"name":<json>}` between `designated_agent` and `session_id`, or `null` when the user named none.

Records also carry what the agent reported about itself at exchange, unverified: `agent_reported` (`platform`, `model { id, version }`) and `agent_model_match` (`match`, `differs`, or null).

A pass on the model check means the user's authenticator signed a commitment naming that model family at grant time. The agent may use other models afterwards; nothing here observes that.

### Changes to the application's agent list (since November 6, 2026)

When the application owner adds an entry to the agent list, changes an entry's status, or changes who users may name, the change is its own chained event, `agent_catalog_changed` (actor `user`, from the dashboard; `app_user_id` null). Its `metadata.change` is one of:

- `entry_added`: `entry` (`agent_id`, `name`, `kind`: `app` or `model`) and `after.status` (`active`).
- `entry_status_changed`: `entry`, `before.status` and `after.status` (`active`, `blocked`, or `archived`), `affected_active_connections` (how many active connections users had designated for that entry at the time; null when the count could not be read) and `affected_connection_ids` (up to 100). Recorded once per environment that held such a connection, otherwise once under `live`.
- `policy_changed`: `before.policy` and `after.policy` (`open`: a listed entry or a typed name; `catalog_only`: listed agent apps only).

The event is a record. A blocked entry cannot be named on new grants; connections that already exist are not changed by it and keep running until they expire or are revoked (their own `connection_revoked` events). Changes made before November 6, 2026 are not in the trail. The chain verifier treats the event like every other chained event; there is nothing extra to check.

## 7. Revocation receipt (since December 2026)

Every revoke answer carries a signed record of when the app revoked the agent's access: `POST /api/v1/revoke` (single connection, a pending grant revoked before the agent exchanged its one-time token, an already-revoked connection, and the bulk form) and the revoke on the hosted review step. The answer's existing fields are unchanged.

Answer fields:

- Single: `revocation_receipt` (a compact JWS) or `revocation_receipt: null` with `revocation_receipt_unavailable`: `ledger_write_failed` (the trail row was not stored; the connection IS revoked), `signing_key_unavailable`, or `no_ledger_row` (an already-revoked connection whose revoke wrote no trail row, before December 7, 2026).
- Bulk: `revocation_receipts[]`, one entry per connection `{ connection_id, revocation_receipt, revocation_receipt_unavailable? }`. One receipt per connection, not one for the set, so that a person handing over their receipt discloses no other connection.
- Already revoked: the receipt is for the ORIGINAL revoke's row, so a lost first answer can be recovered by revoking again.

JWS header: `{ "alg": "RS256", "kid": <app key id>, "typ": "agentadmit-revocation-receipt+jwt" }`. The explicit `typ` keeps a receipt from being taken for an access token. Signed with the app's active signing key. Public keys: `GET /api/v1/apps/{app_id}/signing-keys` (no sign-in; keys in state `active` and `verify_only`, as JWK with `kid`, plus PEM; a key marked compromised is left out).

Claims:

| Claim | Meaning |
| --- | --- |
| `type` | `agentadmit.revocation_receipt.v1` |
| `iss` | `https://agentadmit.com` |
| `app_id`, `connection_id`, `environment` | The app, the revoked connection, `live` or `test`. |
| `revoked_at` | The time from which verification refuses the connection. UTC, a day and an hour that exist. |
| `revoked_by` | `app_api_key`, `owner_dashboard`, `user_at_consent_page`, `kill_switch` (the app's automatic protective boundary), or `not_recorded` (an already-revoked answer over a row written before receipts existed, which does not say who revoked). Read from the original revoke's row, not from whoever asks again. |
| `request_id` | `rrq_` plus 24 base62 characters, also written into the trail row's `metadata.receipt_request_id`. |
| `request_id_in_ledger` | `false` only when the receipt is for a row written before receipts existed. |
| `ledger_event_id`, `ledger_row_hash` | The `connection_revoked` event's `id` and `row_hash` on the consent trail (section 2). |
| `pending_exchange` | `true` when the grant was revoked before the agent exchanged its one-time token. |
| `iat` | Signing time. No `exp`: a record, not a credential. |

No user id, scopes, purpose or intent: the row hash commits to them, and the app owner's consent export shows them.

The trail row is stored and its hash read back before the receipt is signed; when the row is not stored, the answer carries no receipt and says why.

Checks (`verify-revocation-receipt.mjs`): for an answer, that it is of one form, single or bulk, not both; that each place for a receipt holds a receipt, or null with one of the three reasons; and in a bulk answer that `connection_ids`, `revoked_count` and the entries name the same connections, each once, and that each receipt is of the connection its entry names. With `--expect` naming one connection, only that one's receipt is verified; the others are only held against the name of their entry, and a note says so. Then for every receipt: header `alg` and `typ`; signature against the key chosen by `kid`; claim set; `--expect` values; with `--ledger`, the export is this app's, the named event is found, SHA-256 of its `chain_input` equals both its `row_hash` and the receipt's `ledger_row_hash`, and the event name, app, environment, `metadata.connection_id` and `metadata.receipt_request_id` read from the hashed `chain_input` equal the receipt's, and that row says the same about who revoked and about `pending_exchange` (`metadata.pending_exchange` is `true` on the row of a grant cancelled before its exchange and absent on every other revoke's; absent and `false` both mean `false`, and any other value there fails). Continuity of the export is `verify_consent_chain.py`'s job. The `--ledger` check reads `chain_input` as newline-joined fields; `app_user_id` may itself hold a newline, so the fields after it are counted from the end.

What a pass means: the app's key signed this record of when the app revoked the agent's access, and it points at that row of the tamper-evident trail. It does not prove the agent stopped: a call already past verification when the revoke landed still finishes.

## 8. Revocation summary

`GET /api/v1/connections/{connection_id}/revocation-summary` answers `{ connection_id, revocation_summary }`: a compact JWS, made when it is asked for, of what this app's per-call rows (section 1) show around the revoke of one connection. The dashboard saves the same JWS as a `.jwt` file. The receipt (section 7) is signed at the revoke and cannot hold what comes after it; this file can. Asking again later gives a newer file: it can hold more refused checks or a late outcome report.

JWS header: `{ "alg": "RS256", "kid": <app key id>, "typ": "agentadmit-revocation-summary+jwt" }`. Same keys as the receipt.

Times are UTC with microseconds, the spelling inside `chain_input`, and name a day and an hour that exist; `revoke.revoked_at` may be cut to milliseconds, as on the receipt. A **row reference** is `{ row_id, chain_seq, row_hash, at }`. A **listed check** is a row reference plus `scope` (null = the app named none) and `outcome`: null, or `{ reported, reported_at, row_id, chain_seq, row_hash }` of the `outcome_reported` row. An **allowed check** is a stored row that records the decision to allow: it does not show that the answer reached the app, and a check made again after a lost answer can leave more than one row. A **list** is `{ count, listed, rows }`: `count` is whole, `rows` holds the ones nearest to the revoke when there are more than fit.

| Claim | Meaning |
| --- | --- |
| `type`, `iss` | `agentadmit.revocation_summary.v1`, `https://agentadmit.com` |
| `app_id`, `connection_id`, `environment` | As on the receipt. |
| `made_at`, `iat` | When the records were read; when the file was signed. No `exp`. |
| `revoke` | `revoked_at`; `revoked_by` (section 7); `clock`; `trail_row` (`row_id`, `row_hash`, `at` of the `connection_revoked` event, or null; `row_hash` is null for an event from before the consent trail was chained); `pending_exchange`. |
| `records` | `chain_head` (last row of the app's chain the file read; null = no rows); `held_from` (time of the oldest row still held) and `held_from_is_chain_start` (true or false; both are null when no row is held); `unchained_rows` (rows of this connection from before the chain, not used); `reports_without_check` (outcome reports whose check retention has deleted; that check may have been from before the chain, so this can be more than 0 on a chain held from its first row). |
| `allowed.outcomes_reported` | Allowed checks by reported outcome: `executed`, `failed`, `unknown`. |
| `allowed.before` | Allowed checks dated before the revoke: `count`, `last`, the list `reported_after_revoke` (outcome stored at or after the revoke), the number `reported_order_not_known` (outcome stored between the two times of an earlier revoke), and the list `unresolved` (a scope, no outcome). `unresolved.named_no_scope` counts the ones with neither, apart from `count`. `not_listed_because: "app_reported_no_outcomes"` = the app reported none for any check, so they are counted only. |
| `allowed.at_or_after` | List of allowed checks dated at or after the revoke, with the number `unresolved`. With `clock: "database"` these were decided on a state read before the revoke landed. |
| `allowed.order_not_known` | List of allowed checks between the two times of a revoke with `clock: "application"`, with the number `unresolved`. |
| `refused_after` | Refused checks at or after the revoke: `count`, and `by_reason[]` with `reason` (the row's `status`), `count`, `first`, `last`. |
| `refused_order_not_known` | The same for refused checks between the two times of a revoke with `clock: "application"`. |
| `other_rows_after`, `other_rows_order_not_known` | Rows with a status the file does not classify, after the revoke and between its two times. |
| `limits` | What the file does not show, in sentences. |

**The line.** With `clock: "database"` the revoke and the rows are dated by one clock: a row is before `revoked_at`, or at or after it. `revoked_at` is cut to whole milliseconds, so a row dated within that millisecond may have been stored just before the revoke. With `clock: "application"` (revokes before 03:37 UTC on December 27, 2026) they are not. Then `lo` is the earlier of `revoked_at` and `trail_row.at`, `hi` is `trail_row.at`; a row before `lo` is before the revoke, a row at or after `hi` is after it, and the rest have no known order. Without a trail row both are `revoked_at`. The same line sorts allowed checks, refused checks and the times of outcome reports.

**Refusals in v1.** `token_expired`, `token_revoked`, `connection_revoked`, `connection_expired`, `environment_mismatch`, `confirmation_replayed`, `consent_unavailable`, `consent_denied`, `scope_denied`, `confirmation_policy_unavailable`, `confirmation_required`, `confirmation_declined`, `bound_exceeded`. Any other status that is neither `success`, `test` nor `outcome_reported` counts under other rows.

Checks made with a key of the app's other environment are on that environment's chain and not in the file.

No user id, endpoint, agent label, purpose or intent: the row hashes commit to them, and the app owner's export shows them.

Checks (`verify-revocation-summary.mjs`):

1. **Signature and form.** Header `alg` and `typ`; signature against the key chosen by `kid`; claim set; `--expect` values.
2. **The file agrees with itself.** Reported outcomes plus unresolved checks equal the allowed checks; no total is smaller than the rows named under it; the rows that are only counted find free positions of their own (a refusal between the first and last of its reason, a check left out of a list beyond the last one listed, an unlisted allowed check from before the revoke ahead of `before.last`, every row from 1 up to `chain_head`), also where such ranges overlap; a grant cancelled before use has no rows and no reports; every row id is a UUID in lower case; every listed row is on its side of the line, in order, listed once, and no later than `chain_head`; a row the file names more than once is the same row at the same position each time.
3. **The export agrees with the file (`--audit`).** The export is of format 2 (`format_version` 1 is refused: it has no outcome columns). Every row in it has every column of section 1, each a text or null (`chain_seq` a number or null, `metadata` JSON), and an `id` in lower case. For every row with a position, of either environment and also after `chain_head`, and before any row is left out: `SHA-256(chain_input) == row_hash`, the exported columns stand at its start, and the copies beside it (`timestamp`, `metadata`, and in format 2 `outcome`, `outcome_for`, `status_class`) say what it says. No two rows stand at one position, a row whose position follows directly on another row's or on `chain_head`'s has that row's hash as `prev_hash` (positions come from one counter and may have gaps, and across a gap a row may be missing), only the lowest known position of a chain has a null `prev_hash`, a row whose `prev_hash` is the hash of a known row stands next after it among the known ones, no two rows name the same `prev_hash`, one `id` stands for one row (rows from before the chain included), no two reports in the export speak of one check, a report follows an allowed check of its own connection when that check is in the export (both looked at over every row given, after `chain_head` too), a row without a position carries no chain field, is no outcome report and has nothing in the outcome columns (`outcome` may say `unreported`), and the row at `chain_head`'s position, when the export holds it, is `chain_head`. The connection's rows are sorted into the groups again, with time, status and outcome taken from the hashed text, and every count and listed row is compared. `records.unchained_rows` is not: rows from before the chain carry no hash, so the verifier prints the file's number beside the export's. More or fewer than the export holds is a failure. `held_from` and its flag must fit the rows given, also when others are missing: no row is older than a `held_from` that is the chain's start, the chain's first row is the one held from exactly when the flag says so, and `held_from` does not fall between a row and the one that names it. Rows after `chain_head` are left out; so are rows older than `held_from`, with a note that counts them. Rows of the app's other environment are a chain of their own and are left out too. A note says when the export is not one unbroken run from `held_from` to `chain_head` (a filter, a missing page): a row missing from both would then not show. An export that starts at `held_from` with a row whose `prev_hash` is not null is such a part when `held_from_is_chain_start` is true; when it is false, the earlier row is taken as deleted by retention, and a note says so, because a row of the very same time would look the same. When `held_from` is null and the export holds no row either, that fits; the head, which outlives deleted rows, is then not checked. The file's own statement that no row was held (`held_from` null) is not confirmed by an export that still holds some: the head is compared when the export holds a row with its id or at its position, and no count is confirmed. An export that names another app is refused. For a grant cancelled before use, any row of the connection in the export, wherever it stands, contradicts the file.
4. **The revoke's own row (`--ledger`).** The export is this app's; the row's hash, time, connection, app, environment, who revoked and `pending_exchange` (absent or `false` on the row means `false`, any other value but `true` fails), read from the hashed `chain_input` of the consent export.

**Comparing the columns with `chain_input` (v1).** The text starts with these values, each followed by a newline: `v1`, `id`, `chain_seq`, `app_id`, `app_user_id`, `connection_id`, `scope_used`, `endpoint`, `method`, `agent_label`, `purpose`, `user_intent`, `status`, `jti`, `granted_event_id`, `environment`. A null is an empty text (`unknown` for `environment`). After that start come exactly three more parts, separated by newlines: the metadata as JSON text (empty for null), the time in UTC with microseconds, and `prev_hash` (empty for null). Compare the start as one text and do not split it at newlines, because the user id and the free texts may hold some.

A line break in one of those also means that the same text can be cut into other columns. `id`, `app_id`, `connection_id`, `status`, `jti`, `granted_event_id` and `environment` are written by the service and never hold one, so a chained row with one in a column of these is refused, and the status is fixed by counting from the end. A scope name is the app's own: a note counts allowed checks whose scope holds a line break. The connection is not always: a row filed under another connection whose text holds this connection's id on a line of its own is not counted, a note names how many there are, and no whole match is claimed.

Per-call rows are deleted after a retention time, so an export taken much later can hold fewer rows than the file. Check 3 then fails when a row the file counts is gone, or when no row up to `chain_head` is left to compare; when only rows the file does not count are gone and others are left, it passes with the note that the export is not the whole stretch. Save the export with the file.

What a pass means: the app's key signed this summary of the app's check records, and (with `--audit`) the export given agrees with it, as far as the line beside `PASS` says rows were compared. It does not prove the agent stopped. A row is a decision recorded at this one app, not a call and not an answer the app is known to have received, an outcome is what the app reported, and an unresolved check may or may not have been carried out.
