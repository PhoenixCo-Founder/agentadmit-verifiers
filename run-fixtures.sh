#!/usr/bin/env bash
# Self-test: every fixture must produce the expected outcome. Exit 0 only if
# the whole matrix matches. Run from the repository root.
set -u
cd "$(dirname "$0")"
fail=0
expect() { # expect <exit code> <description> <command...>
  local want="$1"; shift; local desc="$1"; shift
  if "$@" >/tmp/agentadmit-verifiers-out.txt 2>&1; then got=0; else got=$?; fi
  if [ "$got" -eq "$want" ]; then echo "ok    exit=$got  $desc"; else echo "WRONG exit=$got (wanted $want)  $desc"; cat /tmp/agentadmit-verifiers-out.txt; fail=1; fi
}
says() { # says <fixed text> <description>: the last command's output holds the text
  if grep -qF -- "$1" /tmp/agentadmit-verifiers-out.txt; then echo "ok    output  $2"; else echo "WRONG output lacks: $1  ($2)"; cat /tmp/agentadmit-verifiers-out.txt; fail=1; fi
}
lacks() { # lacks <fixed text> <description>: the last command's output does not hold the text
  if grep -qF -- "$1" /tmp/agentadmit-verifiers-out.txt; then echo "WRONG output holds: $1  ($2)"; cat /tmp/agentadmit-verifiers-out.txt; fail=1; else echo "ok    output  $2"; fi
}
lacks_line() { # lacks_line <pattern> <description>: no line of the last command's output matches
  if grep -q -- "$1" /tmp/agentadmit-verifiers-out.txt; then echo "WRONG output has a line like: $1  ($2)"; cat /tmp/agentadmit-verifiers-out.txt; fail=1; else echo "ok    output  $2"; fi
}
expect 0 "audit chain: valid from genesis"            python3 verify_audit_chain.py fixtures/audit-export-valid.json
expect 0 "audit chain: anchored start reported"        python3 verify_audit_chain.py fixtures/audit-export-anchored.json
expect 1 "audit chain: deleted middle row detected"    python3 verify_audit_chain.py fixtures/audit-export-deleted-row.json
expect 1 "audit chain: altered row detected"           python3 verify_audit_chain.py fixtures/audit-export-altered-row.json
tmpdir="$(mktemp -d)"
python3 - "$tmpdir" <<'PY'
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
source = "00000000-0000-4000-8000-000000000001"
row_id = "00000000-0000-4000-8000-000000000002"
metadata = {"outcome": "executed", "outcome_for": source, "status_class": "2xx"}
ts = "2026-09-29T20:00:00.000000Z"
fields = ["v1", row_id, "2", "app_1", "user_1", "conn_1", "write:item", "/item", "POST", "agent", "purpose", "intent", "outcome_reported", "test-jti", "", "live", json.dumps(metadata, separators=(",", ":")), ts, ""]
row = {
    "id": row_id, "chain_seq": 2, "app_id": "app_1", "app_user_id": "user_1",
    "connection_id": "conn_1", "scope_used": "write:item", "endpoint": "/item",
    "method": "POST", "agent_label": "agent", "purpose": "purpose",
    "user_intent": "intent", "status": "outcome_reported", "jti": "test-jti",
    "granted_event_id": None, "environment": "live", "metadata": metadata,
    "outcome": "executed", "outcome_for": source, "status_class": "2xx",
    "timestamp": ts, "prev_hash": None,
}
row["chain_input"] = "\n".join(fields)
row["row_hash"] = hashlib.sha256(row["chain_input"].encode()).hexdigest()
doc = {"format_version": 2, "rows": [row]}
(out / "audit-outcome-valid.json").write_text(json.dumps(doc))
tampered = json.loads(json.dumps(doc))
tampered["rows"][0]["outcome"] = "failed"
(out / "audit-outcome-tampered-copy.json").write_text(json.dumps(tampered))
tampered_status = json.loads(json.dumps(doc))
tampered_status["rows"][0]["status_class"] = "5xx"
(out / "audit-outcome-tampered-status.json").write_text(json.dumps(tampered_status))
PY
expect 0 "audit outcome: format2 valid outcome row"    python3 verify_audit_chain.py "$tmpdir/audit-outcome-valid.json"
expect 1 "audit outcome: tampered outcome copy"        python3 verify_audit_chain.py "$tmpdir/audit-outcome-tampered-copy.json"
expect 1 "audit outcome: tampered status class copy"   python3 verify_audit_chain.py "$tmpdir/audit-outcome-tampered-status.json"
rm -rf "$tmpdir"
expect 0 "anchor: valid signed anchor"                 python3 verify_audit_chain.py --verify-anchor fixtures/anchor-valid.json --public-key fixtures/anchor-public-key.pem
expect 1 "anchor: tampered payload rejected"           python3 verify_audit_chain.py --verify-anchor fixtures/anchor-tampered.json --public-key fixtures/anchor-public-key.pem
expect 0 "consent chain: valid"                        python3 verify_consent_chain.py fixtures/consent-export-valid.json
expect 1 "consent chain: deleted row detected"         python3 verify_consent_chain.py fixtures/consent-export-deleted-row.json
expect 0 "evidence: grant (evidence endpoint shape)"   node verify-consent-evidence.mjs fixtures/evidence-consent-grant.json --expect '{"scopes":["read:profile","read:workouts"],"duration":"30d"}'
expect 0 "evidence: v4 grant, catalog digest recomputed"  node verify-consent-evidence.mjs fixtures/evidence-consent-grant-v4.json --expect '{"scopes":["read:profile","read:workouts"]}'
expect 1 "evidence: description edited after ceremony"    node verify-consent-evidence.mjs fixtures/evidence-catalog-description-edited.json
expect 0 "evidence: v5 grant, designated agent bound"     node verify-consent-evidence.mjs fixtures/evidence-consent-grant-v5.json --expect '{"designated_agent":{"agent_id":"agt_fixture00001","name":"Coach Assistant"}}'
expect 1 "evidence: record names a different agent"       node verify-consent-evidence.mjs fixtures/evidence-designated-agent-changed.json
expect 0 "evidence: v6 grant, designated model bound"     node verify-consent-evidence.mjs fixtures/evidence-consent-grant-v6.json --expect '{"designated_model":{"model_id":"agt_fixturemodel1","name":"Claude (Anthropic)"}}'
expect 1 "evidence: record names a different model"       node verify-consent-evidence.mjs fixtures/evidence-designated-model-changed.json
expect 0 "evidence: action confirmation (bare object)" node verify-consent-evidence.mjs fixtures/evidence-action-confirmation.json --expect '{"scope":"manage:subscription","method":"POST"}'
expect 0 "evidence: v2 action, amount/currency/payee bound" node verify-consent-evidence.mjs fixtures/evidence-action-confirmation-v2.json --expect '{"amount":"50.00","currency":"USD","payee":"Alex Rivera Coaching"}'
says "INFO  amount, currency and payee signed as the app reported them" "v2 action: money printed as signed when every check passed"
expect 1 "evidence: v2 action, different amount detected" node verify-consent-evidence.mjs fixtures/evidence-action-confirmation-v2.json --expect '{"amount":"60.00"}'
says "NOT proven signed" "v2 action, a check failed: money not printed as signed"
expect 1 "evidence: v2 action without a payee key refused" node verify-consent-evidence.mjs fixtures/evidence-action-v2-no-payee-key.json
says "FAIL  action commitment shape matches its version" "v2 without payee key: refused by the shape check"
says "PASS  ECDSA P-256 signature verifies with the recorded public key" "v2 without payee key: signature itself valid (shape check isolated)"
lacks "signed as the app reported them" "v2 without payee key: money not printed as signed"
expect 1 "evidence: v1 action carrying an amount refused" node verify-consent-evidence.mjs fixtures/evidence-action-v1-with-amount.json
says "FAIL  action commitment shape matches its version" "v1 with amount: refused by the shape check"
expect 0 "evidence: a nonce in every kind of commitment" node verify-consent-evidence.mjs fixtures/evidence-nonce.json
says "EVIDENCE VALID - 7 ceremony record(s)" "nonce: grant, action v3 and v4, relationship, self, boundaries, owner setting"
expect 1 "evidence: v7 grant without its nonce refused" node verify-consent-evidence.mjs fixtures/evidence-nonce-missing.json
says "FAIL  nonce matches the commitment version  v7 requires a nonce" "v7 without a nonce: refused by the nonce check"
says "PASS  ECDSA P-256 signature verifies with the recorded public key" "v7 without a nonce: its signature is valid"
expect 0 "evidence: every ceremony in a consent export" node verify-consent-evidence.mjs fixtures/consent-export-valid.json
expect 1 "evidence: preimage altered after signing"    node verify-consent-evidence.mjs fixtures/evidence-tampered.json
expect 1 "evidence: --expect mismatch detected"        node verify-consent-evidence.mjs fixtures/evidence-action-confirmation.json --expect '{"summary":"Subscribe to Alex, $5,000/month"}'
expect 0 "evidence: --trust valid COSE key passes"     node verify-consent-evidence.mjs fixtures/evidence-consent-grant.json --trust fixtures/trust-valid.json
expect 1 "evidence: --trust wrong key fails"           node verify-consent-evidence.mjs fixtures/evidence-consent-grant.json --trust fixtures/trust-wrong-key.json
K="--keys fixtures/signing-keys.json"; L="--ledger fixtures/revocation-ledger.json"
expect 0 "receipt: valid, key set, ledger row matched"  node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $K $L --expect '{"connection_id":"conn_fixture0001"}'
expect 0 "receipt: valid, single PEM key"              node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --public-key fixtures/revocation-public-key.pem
expect 0 "receipt: bulk answer, every receipt"         node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk.json $K $L
expect 0 "receipt: bulk answer, one connection chosen" node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk.json $K $L --expect '{"connection_id":"conn_fixture0002"}'
expect 1 "receipt: payload edited after signing"       node verify-revocation-receipt.mjs fixtures/revocation-receipt-tampered.jwt $K
expect 1 "receipt: another key under the same kid"     node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys-wrong-key.json
expect 1 "receipt: replayed for another connection"    node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $K --expect '{"connection_id":"conn_fixture0002"}'
expect 1 "receipt: revoke row edited in the export"    node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $K --ledger fixtures/revocation-ledger-altered.json
expect 1 "receipt: points at another connection's row" node verify-revocation-receipt.mjs fixtures/revocation-receipt-other-row.jwt $K $L
expect 1 "receipt: signed JWT without the receipt typ" node verify-revocation-receipt.mjs fixtures/revocation-receipt-no-typ.jwt $K
expect 0 "consent chain: revocation ledger fixture"    python3 verify_consent_chain.py fixtures/revocation-ledger.json
S="node verify-revocation-summary.mjs"; K="--keys fixtures/summary-signing-keys.json"; A="--audit fixtures/summary-audit-export.json"
expect 0 "summary: valid, export and revoke row matched" $S fixtures/revocation-summary-valid.jwt $K $A --ledger fixtures/summary-ledger.json --expect '{"connection_id":"conn_fixture0001"}'
says "every count and listed row of the audit chain matched in the audit export" "summary: the whole stretch was compared"
expect 0 "summary: the route's answer, single PEM key"  $S fixtures/revocation-summary-answer.json --public-key fixtures/summary-public-key.pem
says "its rows were not checked: pass --audit"          "summary: says so when no export is given"
expect 0 "summary: two clocks, order not known"         $S fixtures/revocation-summary-two-clocks.jwt $K $A
says "refused checks whose order to the revoke is not known: 1" "summary: a refusal between the two times is not called after"
expect 1 "summary: refusals filed as other rows"         $S fixtures/revocation-summary-misfiled-refusal.jwt $K $A
says "refused checks dated at or after the revoke (token_revoked): the file says 0, the export holds 3" "summary: the refusals are named"
expect 0 "summary: every row deleted by retention"       $S fixtures/revocation-summary-all-pruned.jwt $K --audit fixtures/summary-audit-export-empty.json
says "its chain head is not checked"                    "summary: says the head was not checked"
expect 1 "summary: an empty export of another app"       $S fixtures/revocation-summary-all-pruned.jwt $K --audit fixtures/summary-audit-export-other-app.json
says "is an export of app app_other"                    "summary: the other app is named"
expect 1 "summary: in-flight check edited out after signing" $S fixtures/revocation-summary-tampered.jwt $K
expect 1 "summary: another key under the same kid"      $S fixtures/revocation-summary-valid.jwt --keys fixtures/summary-signing-keys-wrong-key.json
expect 0 "summary: one in-flight check short, no export" $S fixtures/revocation-summary-fewer-in-flight.jwt $K
expect 1 "summary: one in-flight check short, export given" $S fixtures/revocation-summary-fewer-in-flight.jwt $K $A
says "allowed checks dated at or after the revoke: the file says 1, the export holds 2" "summary: the missing check is named"
expect 1 "summary: counts that do not add up"           $S fixtures/revocation-summary-wrong-sum.jwt $K
expect 1 "summary: a row given to another connection"   $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-altered.json
says "an exported column differs from the hashed text"  "summary: the moved row is named"
expect 1 "summary: an outcome column contradicts the hash"  $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-outcome-copy.json
says "the exported outcome differs from the hashed text"    "summary: the column is named"
expect 1 "summary: a report without its outcome column"    $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-no-outcome-column.json
says "the outcome column is missing"                        "summary: the missing column is named"
expect 1 "audit chain: a report without its outcome column" python3 verify_audit_chain.py fixtures/summary-audit-export-no-outcome-column.json
expect 0 "summary: rows deleted, an older export given"     $S fixtures/revocation-summary-all-pruned.jwt $K $A
says "no count was confirmed"                               "summary: an older export confirms nothing"
expect 1 "summary: totals smaller than what is listed"      $S fixtures/revocation-summary-outcome-totals.jwt $K
says "outcomes_reported.failed is 0, yet the file names 1"  "summary: the total is named"
expect 1 "summary: the consent export of another app"       $S fixtures/revocation-summary-valid.jwt $K --ledger fixtures/summary-ledger-other-app.json
says "ledger: this is an export of app app_other"           "summary: the other app's trail is named"
expect 1 "receipt: the consent export of another app"       node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json --ledger fixtures/revocation-ledger-other-app.json
says "ledger: this is an export of app app_other"           "receipt: the other app's trail is named"
expect 1 "summary: another row at the chain head"           $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-other-head.json
says "the export has row 3000abcd-0000-4000-8000-000000000999 at position 117" "summary: the other row is named"
expect 0 "summary: a row from before the audit chain"       $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-legacy.json
says "the file counts 0, the export given holds 1"          "summary: its number is shown, not called matched"
expect 1 "summary: an outcome report outside the chain"     $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-unchained-report.json
says "it is not a row from before it (an outcome report)"   "summary: the report outside the chain is named"
expect 1 "audit chain: an outcome report outside the chain" python3 verify_audit_chain.py fixtures/summary-audit-export-unchained-report.json
expect 0 "audit chain: a row from before the chain"         python3 verify_audit_chain.py fixtures/summary-audit-export-legacy.json
expect 1 "summary: two reports for one check"               $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-two-reports.json
says "both report an outcome for check"                     "summary: both reports are named"
expect 1 "summary: a report that names itself"              $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-self-report.json
says "which is not an earlier allowed check of its connection" "summary: the self-report is named"
expect 1 "summary: a second report, another connection"     $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-report-elsewhere.json
says "both report an outcome for check"                     "summary: the report filed elsewhere is named"
expect 1 "summary: a refusal older than the rows held"      $S fixtures/revocation-summary-older-refusal.jwt $K
says "is older than the oldest row the file says is held"   "summary: the older refusal is named"
expect 1 "summary: more refusals than positions"            $S fixtures/revocation-summary-crowded-refusals.jwt $K
says "4 rows do not fit between positions 114 and 116"      "summary: the crowded count is named"
expect 1 "summary: two reasons that need one position"      $S fixtures/revocation-summary-overlapping-refusals.jwt $K
says "need 1 more rows between positions 115 and 115, where 0 are free" "summary: the overlap is named"
expect 1 "summary: more unlisted checks than positions"     $S fixtures/revocation-summary-crowded-before.jwt $K
says "more rows between positions 1 and 8, where 8 are free" "summary: the crowded stretch is named"
expect 1 "summary: revoked on a day that does not exist"    $S fixtures/revocation-summary-no-such-day.jwt $K
says "claim revoke is not in the v1 form"                   "summary: the impossible time is named"
for f in revocation-summary-valid revocation-summary-fewer-in-flight; do
  expect 1 "summary: an environment column changed ($f)"    $S fixtures/$f.jwt $K --audit fixtures/summary-audit-export-other-environment.json
  says "an exported column differs from the hashed text"    "summary: the row is named"
  expect 1 "summary: a connection id as a list ($f)"        $S fixtures/$f.jwt $K --audit fixtures/summary-audit-export-array-column.json
  says "the connection_id column is neither text nor null"  "summary: the column is named"
done
expect 1 "summary: columns cut elsewhere in the same text"  $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-shifted-columns.json
expect 0 "summary: the same, a file that leaves the row out" $S fixtures/revocation-summary-fewer-in-flight.jwt $K --audit fixtures/summary-audit-export-shifted-columns.json
says "1 rows of unclear connection left out"                "summary: the unclear row is told"
lacks "every count and listed row"                          "summary: no whole match is claimed"
expect 1 "summary: a check at position 0"                   $S fixtures/revocation-summary-position-zero.jwt $K
says "claim allowed.at_or_after: not a count with its listed rows" "summary: the position is refused by its form"
expect 1 "summary: a second report after the chain head"    $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-late-second-report.json
says "both report an outcome for check"                     "summary: both reports are named"
expect 0 "summary: a first report after the chain head"     $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-late-first-report.json
says "every count and listed row of the audit chain matched in the audit export" "summary: it is left out of the counts"
expect 0 "summary: held from the first row, a check gone"   $S fixtures/revocation-summary-orphan-from-start.jwt $K
says "may have been from before the audit chain"            "summary: the check can be from before the chain, and is told"
expect 1 "summary: another row between two neighbours"      $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-other-middle.json
says "at position 116 does not follow row"                  "summary: the broken link is named"
expect 1 "summary: the row after the head names another"    $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-other-successor.json
says "does not follow the file's chain head at position 117" "summary: the broken link to the head is named"
for f in class row-id; do
  expect 1 "summary: a report with no such $f"              $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-no-such-$f.json
  says "none the service writes"                            "summary: the report is named"
  expect 1 "audit chain: a report with no such $f"          python3 verify_audit_chain.py fixtures/summary-audit-export-no-such-$f.json
done
expect 1 "summary: thousands of made-up reasons"            $S fixtures/revocation-summary-many-reasons.jwt $K
says "is not a refusal in the v1 form"                      "summary: the reasons are refused"
lacks "more rows between"                                   "summary: and are not compared with each other"
expect 1 "summary: the same file, not signed by the app"    $S fixtures/revocation-summary-many-reasons.jwt --keys fixtures/summary-signing-keys-wrong-key.json
lacks "is not a refusal"                                    "summary: nothing of an unsigned file is worked through"
expect 1 "summary: a list with no position left"            $S fixtures/revocation-summary-crowded-list.jwt $K
says "need 2 more rows between positions 117 and 117"       "summary: the crowded end of the list is named"
expect 1 "summary: a report left out, no position for it"   $S fixtures/revocation-summary-crowded-report.jwt $K
says "need 2 more rows between positions 117 and 117"       "summary: check and report both need one"
expect 1 "summary: one id for two rows"                     $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-one-id-twice.json
says "is in the export twice with different content"        "summary: the id is named"
expect 1 "summary: a report on a refusal from before the chain" $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-report-on-old-refusal.json
says "which is not an earlier allowed check of its connection" "summary: the report is named"
R="fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json"
A1='{"connection_id":"conn_other"}'; A2='{"environment":"live"}'
expect 2 "summary: --expect twice"                          $S fixtures/revocation-summary-valid.jwt $K --expect "$A1" --expect "$A2"
expect 2 "summary: --expect twice, the other order"         $S fixtures/revocation-summary-valid.jwt $K --expect "$A2" --expect "$A1"
expect 2 "receipt: --expect twice"                          node verify-revocation-receipt.mjs $R --expect "$A1" --expect "$A2"
expect 2 "receipt: --expect twice, the other order"         node verify-revocation-receipt.mjs $R --expect "$A2" --expect "$A1"
expect 2 "receipt: an argument it does not know"            node verify-revocation-receipt.mjs $R "--expect=$A1"
expect 1 "receipt: bulk answer, one receipt under two connections" node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-mislabelled.json --keys fixtures/signing-keys.json
says "the answer names connection conn_fixture0002, the signed receipt names conn_fixture0001" "receipt: both are named"
expect 1 "summary: the chain head's id on another row"      $S fixtures/revocation-summary-all-pruned.jwt $K --audit fixtures/summary-audit-export-head-id-elsewhere.json
says "the file's chain head is row"                         "summary: both rows are named"
expect 1 "summary: a late report under another status"      $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-hidden-report.json
says "its metadata reports an outcome"                      "summary: the hidden report is named"
expect 1 "audit chain: a late report under another status"  python3 verify_audit_chain.py fixtures/summary-audit-export-hidden-report.json
W="--keys fixtures/summary-signing-keys-wrong-key.json"; P="--public-key fixtures/summary-public-key.pem"
expect 2 "summary: two sources for the key"                 $S fixtures/revocation-summary-valid.jwt $P $W
expect 2 "summary: two sources, the other order"            $S fixtures/revocation-summary-valid.jwt $W $P
W="--keys fixtures/signing-keys-wrong-key.json"; P="--public-key fixtures/revocation-public-key.pem"
expect 2 "receipt: two sources for the key"                 node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $P $W
expect 2 "receipt: two sources, the other order"            node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $W $P
expect 2 "receipt: --expect that is not JSON"               node verify-revocation-receipt.mjs $R --expect '{x'
expect 1 "receipt: bulk answer, one entry twice"            node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-doubled.json --keys fixtures/signing-keys.json
says "none for conn_fixture0002"                            "receipt: the missing one is named"
expect 2 "receipt: --ledger without a value"                node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json --ledger
expect 2 "receipt: an empty --expect"                       node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json --expect ""
expect 2 "receipt: --expect false"                          node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json --expect false
expect 2 "summary: an export of format 1"                   $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-format-1.json
says "is an export of format 1"                             "summary: the format is named"
expect 2 "summary: an empty --ledger is no check"           $S fixtures/revocation-summary-valid.jwt $K --ledger ""
expect 2 "summary: --expect false is no check"              $S fixtures/revocation-summary-valid.jwt $K --expect false
expect 2 "summary: --expect {} is no check"                 $S fixtures/revocation-summary-valid.jwt $K --expect '{}'
expect 0 "summary: an export of both environments"          $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-both-environments.json
says "every count and listed row of the audit chain matched in the audit export" "summary: the test chain is left out"
expect 0 "summary: an export of a later format"             $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-newer.json
says "format_version 3 is newer than this verifier supports" "summary: the later format is named"
expect 1 "summary: one check listed at two positions"       $S fixtures/revocation-summary-listed-twice.jwt $K
says "a check is listed twice"                              "summary: the double entry is named"
expect 0 "summary: export filtered to the connection"   $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-filtered.json
says "not the whole stretch the file covers"            "summary: a filtered export is told as such"
expect 1 "summary: export without the oldest rows"      $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-late-start.json
says "it starts later than"                             "summary: the reason is named"
expect 1 "summary: asked about another connection"      $S fixtures/revocation-summary-valid.jwt $K --expect '{"connection_id":"conn_fixture0002"}'
expect 1 "summary: a receipt is not a summary"          $S fixtures/revocation-receipt-valid.jwt --keys fixtures/signing-keys.json
expect 2 "summary: an error answer is no input"         $S fixtures/summary-ledger.json $K
expect 1 "audit chain: an outcome column contradicts the hash" python3 verify_audit_chain.py fixtures/summary-audit-export-outcome-copy.json
expect 0 "audit chain: summary export fixture"          python3 verify_audit_chain.py fixtures/summary-audit-export.json
expect 0 "consent chain: summary ledger fixture"        python3 verify_consent_chain.py fixtures/summary-ledger.json
B="--keys fixtures/signing-keys.json"
expect 0 "receipt: bulk answer, one without a receipt"      node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-partial.json $B
says "conn_fixture0002: no receipt (ledger_write_failed)"   "receipt: the reason is told"
expect 1 "receipt: bulk answer, an entry with neither"      node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-no-receipt-field.json $B
says "neither a receipt nor null"                           "receipt: the entry is named"
expect 1 "receipt: a single and a bulk answer in one"       node verify-revocation-receipt.mjs fixtures/revocation-answer-mixed.json $B
says "mixes the single form"                                "receipt: the mix is named"
expect 1 "receipt: bulk answer, a connection it does not name" node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-one-named.json $B --expect "$A2"
says "conn_fixture0002 is not in connection_ids"            "receipt: that connection is named"
expect 0 "receipt: every answer field, claim and row column changed, one at a time" node fixtures/sweep-revocation-receipt.mjs
expect 2 "summary: a row id in upper case"                  $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-upper-case-id.json
expect 1 "summary: a second first row after the head"       $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-second-first-row.json
says "names no earlier row, yet its chain has one"          "summary: the row is named"
expect 1 "summary: an older row with an HTTP class"         $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-legacy-status-class.json
says "the status_class column speaks of an outcome"         "summary: the column is named"
expect 1 "summary: one check twice, the second in upper case" $S fixtures/revocation-summary-listed-twice-upper-case.jwt $K
expect 0 "summary: a grant cancelled before use"            $S fixtures/revocation-summary-cancelled.jwt $K
expect 1 "summary: cancelled before use, a report counted"  $S fixtures/revocation-summary-cancelled-with-report.jwt $K
says "yet the file holds checks or reports on them"         "summary: the contradiction is named"
expect 1 "audit chain: a report on itself, its id without hyphens" python3 verify_audit_chain.py fixtures/summary-audit-export-self-report-bare.json
says "8-4-4-4-12"                                           "audit chain: the spelling is named"
expect 1 "audit chain: the same, the row's own id without hyphens" python3 verify_audit_chain.py fixtures/summary-audit-export-self-report-bare-id.json
says "id must be a UUID in the form 8-4-4-4-12"             "audit chain: the id is named"
expect 1 "summary: cancelled before use, the export holds a refusal of it" $S fixtures/revocation-summary-cancelled.jwt $K --audit fixtures/summary-audit-export-one-refusal.json
says "yet the file says the grant was cancelled before use" "summary: the row is named"
expect 0 "summary: cancelled before use, rows of another connection only" $S fixtures/revocation-summary-cancelled.jwt $K --audit fixtures/summary-audit-export-other-connection.json
expect 1 "receipt: an entry not asked for is mislabelled"   node verify-revocation-receipt.mjs fixtures/revocation-answer-bulk-mislabelled.json $B --expect '{"connection_id":"conn_fixture0001"}'
says "its receipt names conn_fixture0001"                   "receipt: it is named"
tmpdir="$(mktemp -d)"
printf '%s!' "$(cat fixtures/revocation-receipt-valid.jwt)" > "$tmpdir/r.jwt"; printf '%s!' "$(cat fixtures/revocation-summary-valid.jwt)" > "$tmpdir/s.jwt"
expect 1 "receipt: a character that is not base64url"       node verify-revocation-receipt.mjs "$tmpdir/r.jwt" $B
expect 2 "summary: a character that is not base64url"       $S "$tmpdir/s.jwt" $K
node -e 'const a = require("./fixtures/revocation-answer-bulk.json"); const r = a.revocation_receipts[1]; r.revocation_receipt = r.revocation_receipt.split(".").slice(0, 2).join("."); process.stdout.write(JSON.stringify(a))' > "$tmpdir/b.json"
expect 1 "receipt: an entry not asked for is no JWS"        node verify-revocation-receipt.mjs "$tmpdir/b.json" $B --expect '{"connection_id":"conn_fixture0001"}'
says "the receipt of conn_fixture0002: not a compact JWS"   "receipt: it is named"
node -e 'const { connection_id: _c, ...a } = require("./fixtures/revocation-summary-answer.json"); process.stdout.write(JSON.stringify(a))' > "$tmpdir/a.json"
expect 2 "summary: an answer that names no connection"      $S "$tmpdir/a.json" $K
rm -rf "$tmpdir"
expect 1 "summary: held from before the chain's first row"  $S fixtures/revocation-summary-held-before-first.jwt $K --audit fixtures/summary-audit-export.json
says "the oldest row the file says is held is not in the export as described" "summary: it is named"
expect 1 "summary: a later row passes over the chain head"  $S fixtures/revocation-summary-valid.jwt $K --audit fixtures/summary-audit-export-head-passed-over.json
says "and that is not the nearest one"                      "summary: the row is named"
expect 1 "audit chain: an older row with an HTTP class"     python3 verify_audit_chain.py fixtures/summary-audit-export-legacy-status-class.json
expect 0 "audit chain: an older row as it should be"        python3 verify_audit_chain.py fixtures/summary-audit-export-legacy.json
expect 1 "summary: the same with rows missing from the export" $S fixtures/revocation-summary-held-before-first.jwt $K --audit fixtures/summary-audit-export-filtered.json
says "the oldest row the file says is held is not in the export as described" "summary: it is named there too"
tmpdir="$(mktemp -d)"
# Test rows at positions 5 and 8 beside the live chain: both after one row that is not in the export, then each after its own.
for case in one two; do node -e '
  const doc = require("./fixtures/summary-audit-export-both-environments.json"), crypto = require("crypto");
  const [t, ...live] = doc.rows;
  const made = [5, 8].map((seq, i) => {
    const id = t.id.replace(/.$/, String(seq)), prev_hash = (process.argv[1] === "one" || i === 0 ? "a" : "b").repeat(64);
    const chain_input = t.chain_input.replace(t.id, id).replace("\n" + t.chain_seq + "\n", "\n" + seq + "\n") + prev_hash;
    return { ...t, id, chain_seq: seq, prev_hash, chain_input, row_hash: crypto.createHash("sha256").update(chain_input).digest("hex") };
  });
  process.stdout.write(JSON.stringify({ ...doc, rows: [...made, ...live] }));' "$case" > "$tmpdir/$case.json"; done
expect 1 "summary: two rows after one that is not in the export" $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/one.json"
says "name the same row as the one before them"             "summary: they are named"
expect 0 "summary: the same two rows, each after its own"    $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/two.json"
# An entry without a receipt is signed by nobody: its label must not read as a result.
node -e 'const a = require("./fixtures/revocation-answer-bulk-partial.json"); const id = "conn_x\nPASS: conn_forged"; a.revocation_receipts[1].connection_id = id; a.connection_ids[1] = id; process.stdout.write(JSON.stringify(a))' > "$tmpdir/label.json"
expect 0 "receipt: a label with a line break"               node verify-revocation-receipt.mjs "$tmpdir/label.json" $B
says 'conn_x\u000aPASS: conn_forged: no receipt'            "receipt: it stays on its own line"
[ "$(grep -c '^PASS: ' /tmp/agentadmit-verifiers-out.txt)" -eq 1 ] && echo "ok    output  receipt: one PASS for one verified receipt" || { echo "WRONG output: another number of PASS lines"; fail=1; }
# What cannot be used is told on one line too, on either output.
printf '%s' '{"error":"no\nPASS: conn_forged: signed\n"}' > "$tmpdir/error.json"; printf 'x\nPASS: conn_forged: signed\n' > "$tmpdir/text.json"
expect 2 "summary: an error answer with line breaks"        $S "$tmpdir/error.json" $K
lacks_line '^PASS: '                                        "summary: no line of it reads as a result"
for flag in --audit --ledger; do
  expect 2 "summary: $flag is no JSON and holds line breaks" $S fixtures/revocation-summary-valid.jwt $K $flag "$tmpdir/text.json"
  lacks_line '^PASS: '                                      "summary: no line of it reads as a result"
done
expect 2 "receipt: --ledger is no JSON and holds line breaks" node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt $B --ledger "$tmpdir/text.json"
lacks_line '^PASS: '                                        "receipt: no line of it reads as a result"
expect 2 "receipt: --keys is no JSON and holds line breaks" node verify-revocation-receipt.mjs fixtures/revocation-receipt-valid.jwt --keys "$tmpdir/text.json"
lacks_line '^PASS: '                                        "receipt: no line of it reads as a result"
rm -rf "$tmpdir"
# The revoke's own row says the grant was cancelled before its exchange; the signed file says so, or not.
tmpdir="$(mktemp -d)"
node - "$tmpdir" <<'JS'
const crypto = require("crypto"), fs = require("fs"), dir = process.argv[2];
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
fs.writeFileSync(`${dir}/pending.pem`, publicKey.export({ type: "spki", format: "pem" }));
const read = (jwt) => fs.readFileSync(`fixtures/${jwt}`, "utf8").trim().split(".");
const claimsOf = (jwt) => JSON.parse(Buffer.from(read(jwt)[1], "base64url"));
const write = (name, jwt, claims) => {
  const input = `${read(jwt)[0]}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}`;
  fs.writeFileSync(`${dir}/${name}.jwt`, `${input}.${crypto.sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`);
};
function ledger(name, file, pending_exchange = true) {
  const doc = JSON.parse(fs.readFileSync(`fixtures/${file}`, "utf8")), row = doc.events[0];
  const metadata = { ...row.metadata, pending_exchange };
  row.chain_input = row.chain_input.replace(JSON.stringify(row.metadata), JSON.stringify(metadata));
  row.metadata = metadata;
  row.row_hash = crypto.createHash("sha256").update(row.chain_input).digest("hex");
  fs.writeFileSync(`${dir}/${name}.json`, JSON.stringify({ ...doc, events: [row], count: 1 }));
  return row;
}
const receipt = { ...claimsOf("revocation-receipt-valid.jwt"), ledger_row_hash: ledger("pending-receipt-ledger", "revocation-ledger.json").row_hash };
write("pending-receipt-said", "revocation-receipt-valid.jwt", { ...receipt, pending_exchange: true });
write("pending-receipt-not-said", "revocation-receipt-valid.jwt", receipt);
write("pending-receipt-made-up", "revocation-receipt-valid.jwt", { ...claimsOf("revocation-receipt-valid.jwt"), pending_exchange: true });
const row_hash = ledger("pending-summary-ledger", "summary-ledger.json").row_hash;
const cancelled = claimsOf("revocation-summary-cancelled.jwt"), used = claimsOf("revocation-summary-valid.jwt");
for (const [name, c] of [["pending-summary-said", cancelled], ["pending-summary-not-said", used]]) {
  write(name, "revocation-summary-valid.jwt", { ...c, revoke: { ...c.revoke, trail_row: { ...used.revoke.trail_row, row_hash } } });
}
write("pending-summary-made-up", "revocation-summary-valid.jwt", { ...cancelled, revoke: { ...cancelled.revoke, trail_row: used.revoke.trail_row } });
// A missing field and false both mean false; a value that is neither true nor false is no answer.
[["text", "true"], ["number", 1], ["null", null], ["nested", [{ marker_not_printed: true }]], ["false", false]].forEach(([name, value]) => {
  write(`pending-receipt-${name}`, "revocation-receipt-valid.jwt", { ...receipt, ledger_row_hash: ledger(`pending-receipt-${name}-ledger`, "revocation-ledger.json", value).row_hash });
  const odd = ledger(`pending-summary-${name}-ledger`, "summary-ledger.json", value).row_hash;
  write(`pending-summary-${name}`, "revocation-summary-valid.jwt", { ...used, revoke: { ...used.revoke, trail_row: { ...used.revoke.trail_row, row_hash: odd } } });
});
JS
for f in receipt summary; do
  P="node verify-revocation-$f.mjs $tmpdir/pending-$f"; O="--public-key $tmpdir/pending.pem --ledger $tmpdir/pending-$f-ledger.json"
  expect 0 "$f: cancelled before its exchange, its row says so"   $P-said.jwt $O
  expect 1 "$f: its row says cancelled before the exchange, the file does not" $P-not-said.jwt $O
  says "the hashed row says pending_exchange true" "$f: the difference is named"
  L=fixtures/revocation-ledger.json; [ $f = summary ] && L=fixtures/summary-ledger.json
  expect 1 "$f: it says cancelled before the exchange, its row does not" $P-made-up.jwt --public-key $tmpdir/pending.pem --ledger $L
  says "the hashed row does not say pending_exchange true" "$f: the difference is named"
  expect 0 "$f: its row holds a pending_exchange of false" $P-false.jwt --public-key $tmpdir/pending.pem --ledger $tmpdir/pending-$f-false-ledger.json
  for v in text number null nested; do
    expect 1 "$f: its row holds a pending_exchange of another form, $v" $P-$v.jwt --public-key $tmpdir/pending.pem --ledger $tmpdir/pending-$f-$v-ledger.json
    says "the hashed row says pending_exchange" "$f: that value is named"
  done
  says "says pending_exchange neither true nor false" "$f: a nested value is told"
  lacks "marker_not_printed" "$f: it is not printed"
done
# A row after the chain head whose metadata holds numbers; the copy beside the hashed text is edited as text.
node - "$tmpdir" <<'JS'
const crypto = require("crypto"), fs = require("fs"), dir = process.argv[2];
const doc = JSON.parse(fs.readFileSync("fixtures/summary-audit-export.json", "utf8"));
const last = doc.rows.at(-1), id = "3000abcd-0000-4000-8000-0000000000aa", chain_seq = last.chain_seq + 1;
function write(name, hashed, shown) {
  const row = { ...last, id, chain_seq, status: "success", metadata: "HERE", outcome: null, outcome_for: null, status_class: null, prev_hash: last.row_hash };
  const time = last.chain_input.split("\n").at(-2);
  row.chain_input = ["v1", id, chain_seq, ...["app_id", "app_user_id", "connection_id", "scope_used", "endpoint", "method", "agent_label", "purpose", "user_intent", "status", "jti", "granted_event_id", "environment"].map((c) => row[c] ?? ""), hashed, time, row.prev_hash].join("\n");
  row.row_hash = crypto.createHash("sha256").update(row.chain_input).digest("hex");
  fs.writeFileSync(`${dir}/numbers-${name}.json`, JSON.stringify({ ...doc, rows: [...doc.rows, row] }).replace('"HERE"', shown));
}
write("same", '{"n": 9007199254740993, "d": 0.1, "f": 1.0, "e": 1000000000000000128, "t": "a \\"1.0\\" [{,"}', '{"n":9007199254740992,"d":0.1,"f":1,"e":1000000000000000100,"t":"a \\"1.0\\" [{,"}');
write("exact", '{"n": 9007199254740993}', '{"n":9007199254740993}');
write("decimal", '{"d": 0.1}', '{"d":0.10000000000000000001}');
write("whole", '{"n": 9007199254740992}', '{"n":9007199254740993}');
write("near", '{"n": 9007199254740993}', '{"n":9007199254740994}');
write("true", '{"n": 1}', '{"n":true}');
write("twice", '{"n": 1}', '{"n":2,"n":1}');
JS
for f in same exact; do
  expect 0 "audit chain: metadata numbers, $f"             python3 verify_audit_chain.py "$tmpdir/numbers-$f.json"
  expect 0 "summary: metadata numbers, $f"                 $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/numbers-$f.json"
done
for f in decimal whole near true; do
  expect 1 "audit chain: metadata number edited, $f"       python3 verify_audit_chain.py "$tmpdir/numbers-$f.json"
  expect 1 "summary: metadata number edited, $f"           $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/numbers-$f.json"
  says "the exported metadata differs from the hashed text" "summary: the column is named"
done
expect 2 "audit chain: a name given twice"                 python3 verify_audit_chain.py "$tmpdir/numbers-twice.json"
expect 2 "summary: a name given twice"                     $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/numbers-twice.json"
# A number of 200,002 digits, zeros inside: read in a moment, not in minutes.
node -e 'const fs = require("fs"), t = fs.readFileSync("fixtures/summary-audit-export.json", "utf8"); fs.writeFileSync(process.argv[1], t.replace("{", `{"more": 1${"0".repeat(200000)}1,`))' "$tmpdir/long-number.json"
started=$SECONDS
expect 0 "summary: a very long number beside the rows"     $S fixtures/revocation-summary-valid.jwt $K --audit "$tmpdir/long-number.json"
expect 0 "summary: it is read within 5 seconds"            test $((SECONDS - started)) -le 5
echo '{"error":{"toString":null}}' > "$tmpdir/error-object.json"
expect 2 "summary: an error answer that is no text"        $S "$tmpdir/error-object.json" $K
says "no revocation_summary in the input" "summary: it is told in one line"
rm -rf "$tmpdir"
expect 0 "chains: every column of every row changed, one at a time" python3 fixtures/sweep-chain-columns.py
expect 0 "summary: every column and claim changed, one at a time" node fixtures/sweep-revocation-summary.mjs
tail -4 /tmp/agentadmit-verifiers-out.txt
expect 0 "summary: right files of 400 random histories pass" node fixtures/random-revocation-summary.mjs
tail -4 /tmp/agentadmit-verifiers-out.txt
exit $fail
