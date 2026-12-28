#!/usr/bin/env python3
"""
PUBLISHED COPY: https://github.com/PhoenixCo-Founder/agentadmit-verifiers
(keep this file and the public one identical; the test suite runs this copy).

verify_audit_chain.py - third-party verifier for the AgentAdmit per-call audit
trail's tamper-evident hash chain. Standard library only; no network for audit
chain verification. Anchor signature verification requires `cryptography`:
  pip install cryptography

Usage:
  python3 verify_audit_chain.py audit-export.json
  curl -s "https://agentadmit.com/api/v1/audit/export?environment=live&format=json" \
    -H "Authorization: Bearer $AGENTADMIT_API_KEY" | python3 verify_audit_chain.py -

  # Verify a signed daily chain-head anchor (requires `cryptography`):
  python3 verify_audit_chain.py --verify-anchor anchor.json --public-key app_public_key.pem
    where anchor.json is the body of GET /api/v1/audit/chain-head
    and   app_public_key.pem is the SPKI PEM from GET /api/v1/apps/{app_id} field public_key

Input: the JSON body of GET /api/v1/audit/export (an object with "rows"), or a
bare JSON array of rows. Combine pages in export order before verifying; for
continuity checks export the full app/environment segment without
connection_id or app_user_id filters (those filters skip interleaved rows).

What it proves, from the export contents alone:
  1. INTEGRITY: SHA-256(chain_input) == row_hash for every chained row.
  2. ORDER: chain_seq strictly increases within each (app_id, environment).
  3. CONTINUITY: each row's prev_hash equals the previous chained row's
     row_hash. Any deleted, altered, or reordered MIDDLE row breaks this.
  4. COLUMNS: every column this script knows of a chained row says what the
     hashed text says. (The hash covers chain_input; people read the columns.)
     A column it does not know is named in a note and not compared.
  5. OUTCOMES: reported outcome copies agree with hash-covered metadata.
     These record what the app reported happened, not proof of execution.
  6. ANCHOR: the first exported row of a chain may carry a non-NULL
     prev_hash. That is the fingerprint of history outside this export,
     pruned by the retention window (oldest rows first) or before the
     `from` bound. It is reported, never a failure. A NULL prev_hash on the
     first row is genesis.

Unchained rows (pre-chain legacy, NULL row_hash) are reported, never failures,
unless one appears AFTER a chain has started or carries another chain field.
Nothing proves what they say: no hash covers them.

Not told apart: null and an empty text (environment: null and "unknown"), and
"unreported" and null in outcome; the hashed text is the same for both. A
free text with a line break is reported: such a text could be cut into other
columns.

Exit codes: 0 valid, 1 a check failed, 2 the input is not such an export.

Ceiling: tamper-EVIDENT, never tamper-proof. A self-consistent export cannot
prove completeness, and an operator rewriting and re-chaining history is
detectable only by comparing exports taken at different times.
"""

import hashlib
import json
import re
import sys
import uuid
from decimal import Decimal

SUPPORTED_FORMAT_VERSION = 2
ANCHOR_TYPE = "agentadmit.audit.chain_head.v1"

# In the order chain_input holds them, after "v1".
HASHED_COLUMNS = ("id", "chain_seq", "app_id", "app_user_id", "connection_id", "scope_used", "endpoint", "method", "agent_label",
                  "purpose", "user_intent", "status", "jti", "granted_event_id", "environment")
NO_LINE_BREAK = ("id", "app_id", "connection_id", "status", "jti", "granted_event_id", "environment")
TEXT_COLUMNS = tuple(c for c in HASHED_COLUMNS if c != "chain_seq") + ("timestamp", "prev_hash", "row_hash", "chain_input")
OUTCOME_COLUMNS = ("outcome", "outcome_for", "status_class")  # since format 2
KNOWN_COLUMNS = {*TEXT_COLUMNS, *OUTCOME_COLUMNS, "chain_seq", "metadata"}

def say(line):
    """Print one line that stays one line: a text from the export could hold a
    line break and read as another result."""
    print("".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in line)
          .encode(sys.stdout.encoding or "utf-8", "backslashreplace").decode(sys.stdout.encoding or "utf-8"))


def read_json(text):
    """JSON as the service writes it. A name given twice would be read
    differently by different readers, and NaN and Infinity are not JSON."""
    def members(pairs):
        names = dict(pairs)
        if len(names) != len(pairs):
            raise ValueError("a name stands twice in one object")
        return names

    def no_number(name):
        raise ValueError(f"{name} is not a JSON number")

    def number(text):
        try:
            return Decimal(text)
        except ArithmeticError:
            raise ValueError(f"{text} is out of range") from None
    return json.loads(text, object_pairs_hook=members, parse_constant=no_number, parse_float=number)


def same_json(shown, hashed):
    """The exported value is the hashed one. Python alone takes 1 and true for
    the same value. Numbers are compared exactly (1.0 is 1); the service sends
    them as 64-bit floating point, so a hashed number that has no such form may
    also stand in the export as the nearest one that has."""
    if isinstance(shown, dict) and isinstance(hashed, dict):
        return shown.keys() == hashed.keys() and all(same_json(shown[k], hashed[k]) for k in shown)
    if isinstance(shown, list) and isinstance(hashed, list):
        return len(shown) == len(hashed) and all(map(same_json, shown, hashed))
    if isinstance(shown, bool) or isinstance(hashed, bool):
        return shown is hashed
    if isinstance(shown, (int, Decimal)) and isinstance(hashed, (int, Decimal)):
        return Decimal(shown) == Decimal(hashed) or Decimal(shown) == Decimal(repr(float(hashed)))
    return type(shown) is type(hashed) and shown == hashed


def micros(value):
    """A UTC time as the hashed text spells it (six decimals and Z), or None."""
    m = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,6}))?(?:Z|\+00(?::?00)?)", value or "")
    return m and f"{m[1]}T{m[2]}.{(m[3] or '').ljust(6, '0')}Z"


def verify_anchor(anchor_path: str, public_key_path: str) -> int:
    """Verify a signed daily chain-head anchor from GET /api/v1/audit/chain-head.

    Requires: pip install cryptography
    The canonical payload is JSON.stringify(payload) with the exact key order
    returned by the endpoint (sorted lexicographically, RFC 8785 JCS subset).
    The signature is base64url(RSA-SHA256(UTF-8(canonical_json))).
    """
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        print("FAIL: anchor signature verification requires `cryptography` (pip install cryptography)")
        return 2

    import base64

    raw = sys.stdin.read() if anchor_path == "-" else open(anchor_path, encoding="utf-8").read()
    anchor = json.loads(raw)
    payload = anchor.get("payload")
    signature_b64 = anchor.get("signature")
    kid = anchor.get("kid")
    if not payload or not signature_b64 or not kid:
        print("FAIL: anchor JSON must contain payload, signature, and kid")
        return 1

    expected_type = payload.get("type")
    if expected_type != ANCHOR_TYPE:
        say(f"FAIL: unexpected anchor type {expected_type!r}; expected {ANCHOR_TYPE!r}")
        return 1

    # Verify the key order matches lexicographic sort (JCS).
    keys = list(payload.keys())
    if keys != sorted(keys):
        say(f"FAIL: payload keys are not in lexicographic order: {keys}")
        return 1

    canonical_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    # Pad the base64url to a multiple of 4 before decoding.
    sig_bytes = base64.urlsafe_b64decode(signature_b64 + "==")

    pub_pem = open(public_key_path, "rb").read()
    public_key = serialization.load_pem_public_key(pub_pem)

    try:
        public_key.verify(sig_bytes, canonical_bytes, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        print("FAIL: RSA-SHA256 signature verification failed — anchor may have been tampered with")
        return 1
    except Exception as exc:
        say(f"FAIL: signature verification error: {exc}")
        return 1

    app_id = payload.get("app_id", "?")
    environment = payload.get("environment", "?")
    head_hash = payload.get("head_hash", "?")
    head_seq = payload.get("head_seq", "?")
    anchored_at = payload.get("anchored_at", "?")
    say(f"ANCHOR VALID  kid={kid}  app={app_id}  env={environment}")
    say(f"  anchored_at={anchored_at}  head_seq={head_seq}  head_hash={str(head_hash)[:32]}...")
    print("  RSA-SHA256 signature verified against provided public key.")
    print("  Cross-check: export rows after this anchor should have this hash as prev_hash on the first retained row.")
    return 0


def sha256_hex(text):
    """None for a text no database could hold (half a surrogate pair)."""
    try:
        return hashlib.sha256((text or "").encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return None


def hashed_metadata(row):
    """Compare the readable columns with the hashed text they are copies of and
    return the metadata inside that text. ValueError says what differs.

    The free texts may hold line breaks, so the text is not split to read the
    columns: the columns must rebuild its start exactly.
    """
    text = row["chain_input"]
    if text is None:
        raise ValueError("the row has a row_hash and no chain_input")
    if not text.startswith("v1\n"):
        raise ValueError("unsupported chain preimage version")
    shown = [str(row[c]) if row[c] is not None else "unknown" if c == "environment" else "" for c in HASHED_COLUMNS]
    start = "\n".join(["v1", *shown]) + "\n"
    if not text.startswith(start):
        parts = text.split("\n")
        names = [c for c, a, b in zip(HASHED_COLUMNS, shown, parts[1:]) if a != b] if len(parts) == len(HASHED_COLUMNS) + 4 else []
        raise ValueError(f"{', '.join(names) or 'an exported column'} differs from hash-covered value")
    # The same text could be cut into other columns at a line break. What the
    # service writes itself holds none.
    for name in NO_LINE_BREAK:
        if "\n" in (row[name] or ""):
            raise ValueError(f"the {name} column holds a line break, so the columns cannot be told apart in the hashed text")
    # JSON text and the two fields after it hold no line break.
    rest = text[len(start):].split("\n")
    if len(rest) != 3 or micros(rest[1]) != rest[1]:
        raise ValueError("the hashed text does not end in metadata, time and previous hash")
    metadata_text, hashed_time, hashed_prev = rest
    if (row["prev_hash"] or "") != hashed_prev:
        raise ValueError("prev_hash differs from hash-covered value")
    if micros(row["timestamp"]) != hashed_time:
        raise ValueError("timestamp differs from hash-covered value")
    metadata = read_json(metadata_text) if metadata_text else None
    if not same_json(row["metadata"], metadata):
        raise ValueError("metadata differs from hash-covered value")
    return metadata


def check_shape(row, outcome_columns):
    """Every column is there in every row, null ones too."""
    for name in TEXT_COLUMNS + (OUTCOME_COLUMNS if outcome_columns else ()):
        if name not in row:
            raise ValueError(f"the {name} column is missing")
    for name in TEXT_COLUMNS + OUTCOME_COLUMNS:
        if not isinstance(row.get(name), (str, type(None))):
            raise ValueError(f"the {name} column is neither text nor null")
    for name in ("chain_seq", "metadata"):
        if name not in row:
            raise ValueError(f"the {name} column is missing")
    if row["chain_seq"] is not None and (type(row["chain_seq"]) is not int or row["chain_seq"] < 1):
        raise ValueError("chain_seq is no position in a chain")
    if row["prev_hash"] is not None and not re.fullmatch("[0-9a-f]{64}", row["prev_hash"]):
        raise ValueError("prev_hash is no hash")


def check_outcome_binding(row, metadata):
    """Validate the outcome copies against the metadata inside the hashed text."""
    row_id = row["id"]
    protected = metadata if isinstance(metadata, dict) else {}
    is_report = (row.get("status") == "outcome_reported"
                 or protected.get("outcome_for") is not None
                 or row.get("outcome_for") is not None
                 or row.get("outcome") in ("executed", "failed", "unknown"))
    if not is_report:
        if row.get("outcome") not in (None, "unreported") or row.get("status_class") is not None:
            raise ValueError("unexpected outcome fields on non-outcome row")
        return
    for field in ("outcome", "outcome_for", "status_class"):
        exported, hashed = row.get(field), protected.get(field)
        if field == "outcome_for" and isinstance(exported, str) and isinstance(hashed, str):
            # The column is a UUID (lower case); the hashed text keeps the
            # spelling the app sent.
            exported, hashed = exported.lower(), hashed.lower()
        if exported != hashed:
            raise ValueError(f"{field} differs from hash-covered metadata")
    if protected.get("outcome") not in ("executed", "failed", "unknown"):
        raise ValueError("invalid reported outcome")
    target = protected.get("outcome_for")
    if not isinstance(target, str):
        raise ValueError("outcome_for must be a UUID")
    # uuid.UUID() alone also takes spellings without hyphens, in braces or as a URN.
    for name, value in (("outcome_for", target), ("id", row_id)):
        if str(uuid.UUID(value)) != value.lower():
            raise ValueError(f"{name} must be a UUID in the form 8-4-4-4-12")
    if target.lower() == row_id.lower():
        raise ValueError("outcome row cannot refer to itself")
    if protected.get("status_class") not in (None, "1xx", "2xx", "3xx", "4xx", "5xx"):
        raise ValueError("invalid status_class")
    if row["status"] != "outcome_reported":
        raise ValueError("outcome report must have outcome_reported status")


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--verify-anchor":
        anchor_path = args[1] if len(args) > 1 else "-"
        public_key_path = None
        for i, a in enumerate(args):
            if a == "--public-key" and i + 1 < len(args):
                public_key_path = args[i + 1]
        if public_key_path is None:
            print("Usage: verify_audit_chain.py --verify-anchor anchor.json --public-key app_public_key.pem")
            return 2
        return verify_anchor(anchor_path, public_key_path)

    src = args[0] if args else "-"
    try:
        raw = sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read()
        data = read_json(raw)
    except (OSError, ValueError, RecursionError) as exc:
        say(f"FAIL: the input is not one JSON document: {exc}")
        return 2
    fv = app_id = None
    rows = data
    if isinstance(data, dict):
        rows = data.get("rows")
        if rows is None:
            print("FAIL: no 'rows' member; is this a consent export? use verify_consent_chain.py")
            return 2
        fv = data.get("format_version")
        app_id = data.get("app_id")
        if fv is not None and type(fv) is not int:
            print("FAIL: format_version is not a whole number")
            return 2
        if fv is not None and fv > SUPPORTED_FORMAT_VERSION:
            print(f"WARNING: export format_version {fv} is newer than this verifier supports ({SUPPORTED_FORMAT_VERSION}); update the verifier")
        elif fv is not None:
            print(f"export format_version: {fv}")
    if not isinstance(rows, list) or not all(
            isinstance(r, dict) and all(isinstance(r.get(c), str) and r[c] for c in ("id", "app_id")) for r in rows):
        print("FAIL: the input holds an entry that is not a row of the export (id and app_id are needed)")
        return 2
    # Format 1 had no outcome columns. Where one row has one, all have all.
    outcome_columns = (fv or 0) >= 2 or any(c in r for r in rows for c in OUTCOME_COLUMNS)

    failures = []
    chained = unchained = anchored = broken_lines = 0
    heads = {}  # (app_id, environment) -> previous row_hash
    last_seq = {}

    for r in rows:
        if app_id is not None and r["app_id"] != app_id:
            failures.append(f"row {r['id']} is of app {r['app_id']}, the export names app {app_id}")
        try:
            check_shape(r, outcome_columns)
        except ValueError as exc:
            failures.append(f"row {r['id']}: {exc}")
            continue
        key = (r["app_id"], r["environment"] or "unknown")
        row_hash = r["row_hash"]
        if row_hash is None:
            # Outcome reporting postdates chaining; an outcome cannot be
            # presented as an unverifiable legacy row by stripping its hash.
            metadata = r["metadata"]
            if (r["status"] == "outcome_reported"
                    or r.get("outcome_for") is not None
                    or r.get("outcome") not in (None, "unreported")
                    or r.get("status_class") is not None
                    or (isinstance(metadata, dict) and metadata.get("outcome_for") is not None)):
                failures.append(f"unchained outcome report at {r['id']}")
            if any(r[c] is not None for c in ("chain_seq", "prev_hash", "chain_input")):
                failures.append(f"row {r['id']} has no row_hash, yet it carries another chain field")
            unchained += 1
            # The export puts the rows from before the chain first, whatever
            # environment they show.
            if any(app == r["app_id"] for app, _ in heads):
                failures.append(f"unchained row {r['id']} AFTER chain started")
            continue

        chained += 1
        if sha256_hex(r["chain_input"]) != row_hash:
            failures.append(f"row_hash mismatch at {r['id']} (content altered?)")
        try:
            check_outcome_binding(r, hashed_metadata(r))
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
            failures.append(f"row {r['id']}: {exc}")
        if any("\n" in (r[c] or "") for c in TEXT_COLUMNS if c != "chain_input"):
            broken_lines += 1
        seq = r["chain_seq"]
        if seq is None:
            failures.append(f"row {r['id']} has a row_hash and no chain_seq")
        else:
            if seq <= last_seq.get(key, 0):
                failures.append(f"chain_seq not increasing at {r['id']} (reordered export?)")
            last_seq[key] = seq
        prev = r["prev_hash"]
        if key not in heads:
            if prev is not None:
                anchored += 1  # continues history outside this export
        elif prev != heads[key]:
            failures.append(
                f"chain break at {r['id']}: prev_hash {str(prev)[:16]}... != prior row_hash {heads[key][:16]}... (row deleted or reordered?)"
            )
        heads[key] = row_hash

    print(f"chained rows verified: {chained} | unchained (legacy): {unchained} | chains: {len(heads)} | anchored starts: {anchored}")
    unknown = sorted({c for r in rows for c in r} - KNOWN_COLUMNS)
    if unknown:
        say(f"note: this verifier does not know the column(s) {json.dumps(unknown)}: not compared with the hashed text")
    if failures:
        print("FAIL:")
        for f in failures:
            say(f" - {f}")
        return 1
    if broken_lines:
        print(f"note: {broken_lines} chained row(s) hold a line break in a free text. Their hashed text is intact; where one column ends and the next begins is not proven for them, read chain_input")
    print("AUDIT CHAIN VALID - no deletion, alteration, or reordering detected within the export")
    return 0


if __name__ == "__main__":
    sys.exit(main())
