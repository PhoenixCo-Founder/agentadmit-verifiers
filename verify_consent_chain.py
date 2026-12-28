#!/usr/bin/env python3
"""
verify_consent_chain.py - third-party verifier for the AgentAdmit consent
trail's tamper-evident hash chain. Standard library only; no network.

Usage:
  python3 verify_consent_chain.py consent-export.json
  curl -s "https://agentadmit.com/api/v1/consent/export?environment=live&format=json" \
    -H "Authorization: Bearer $AGENTADMIT_API_KEY" | python3 verify_consent_chain.py -

Input: the JSON body of GET /api/v1/consent/export (an object with "events"),
or a bare JSON array of events. Combine pages in export order first.

What it proves, from the export contents alone:
  1. INTEGRITY: SHA-256(chain_input) == row_hash for every chained row.
  2. CONTINUITY: within each (app_id, environment), each decision event's
     prev_hash equals the previous decision event's row_hash (export order).
  3. GENESIS: the first chained row of each chain has prev_hash NULL.
  4. COLUMNS: every column this script knows of a chained event says what the
     hashed text says. (The hash covers chain_input; people read the columns.)
     A column it does not know is named in a note and not compared.

Every event is chained except the evaluation events (evaluated_allow /
evaluated_deny), which age out under the plan's retention window and are
unchained by design. Unchained rows are reported, never failures, unless a
non-evaluation event appears unchained AFTER its chain has started, or an
event without a row_hash carries another chain field. Nothing proves what
they say: no hash covers them.

Not told apart: null and an empty text; the hashed text is the same for both.
A free text with a line break is reported: such a text could be cut into
other columns.

Exit codes: 0 valid, 1 a check failed, 2 the input is not such an export.

Passkey evidence inside presence_verified* events is verified separately by
verify-consent-evidence.mjs.

Ceiling: tamper-EVIDENT, never tamper-proof. A self-consistent export cannot
prove completeness, and an operator rewriting and re-chaining history is
detectable only by comparing exports taken at different times.
"""

import hashlib
import json
import re
import sys
from decimal import Decimal

SUPPORTED_FORMAT_VERSION = 1
UNCHAINED_BY_DESIGN = {"evaluated_allow", "evaluated_deny"}

# In the order chain_input holds them, after "v1".
HASHED_COLUMNS = ("id", "app_id", "app_user_id", "caller_class", "scope_group", "event", "actor", "environment", "terms_version")
NO_LINE_BREAK = ("id", "app_id", "caller_class", "event", "actor", "environment")
TEXT_COLUMNS = HASHED_COLUMNS + ("created_at", "prev_hash", "row_hash", "chain_input")
KNOWN_COLUMNS = {*TEXT_COLUMNS, "metadata"}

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
    shown = [str(row[c]) if row[c] is not None else "" for c in HASHED_COLUMNS]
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
    if micros(row["created_at"]) != hashed_time:
        raise ValueError("created_at differs from hash-covered value")
    metadata = read_json(metadata_text) if metadata_text else None
    if not same_json(row["metadata"], metadata):
        raise ValueError("metadata differs from hash-covered value")
    return metadata


def check_shape(event):
    """Every column is there in every event, null ones too."""
    for name in TEXT_COLUMNS + ("metadata",):
        if name not in event:
            raise ValueError(f"the {name} column is missing")
        if name != "metadata" and not isinstance(event[name], (str, type(None))):
            raise ValueError(f"the {name} column is neither text nor null")
    if event["prev_hash"] is not None and not re.fullmatch("[0-9a-f]{64}", event["prev_hash"]):
        raise ValueError("prev_hash is no hash")


def main() -> int:
    src = sys.argv[1] if len(sys.argv) > 1 else "-"
    try:
        raw = sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read()
        data = read_json(raw)
    except (OSError, ValueError, RecursionError) as exc:
        say(f"FAIL: the input is not one JSON document: {exc}")
        return 2
    app_id = None
    events = data
    if isinstance(data, dict):
        events = data.get("events")
        if events is None:
            print("FAIL: no 'events' member; is this an audit export? use verify_audit_chain.py")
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
    if not isinstance(events, list) or not all(
            isinstance(e, dict) and all(isinstance(e.get(c), str) and e[c] for c in ("id", "app_id", "event")) for e in events):
        print("FAIL: the input holds an entry that is not an event of the export (id, app_id and event are needed)")
        return 2

    failures = []
    chained = unchained = broken_lines = 0
    heads = {}  # (app_id, environment) -> previous row_hash

    for e in events:
        if app_id is not None and e["app_id"] != app_id:
            failures.append(f"event {e['id']} is of app {e['app_id']}, the export names app {app_id}")
        try:
            check_shape(e)
        except ValueError as exc:
            failures.append(f"event {e['id']}: {exc}")
            continue
        key = (e["app_id"], e["environment"] or "unknown")
        row_hash = e["row_hash"]
        if row_hash is None:
            unchained += 1
            if any(e[c] is not None for c in ("prev_hash", "chain_input")):
                failures.append(f"event {e['id']} has no row_hash, yet it carries another chain field")
            if e["event"] not in UNCHAINED_BY_DESIGN and key in heads:
                # A chained decision event can never be followed by an
                # unchained one; pre-chain legacy rows come first.
                failures.append(f"unchained {e['event']} event {e['id']} AFTER chain started")
            continue

        chained += 1
        if sha256_hex(e["chain_input"]) != row_hash:
            failures.append(f"row_hash mismatch at {e['id']} (content altered?)")
        try:
            hashed_metadata(e)
        except (ValueError, OverflowError, RecursionError) as exc:
            failures.append(f"event {e['id']}: {exc}")
        if any("\n" in (e[c] or "") for c in TEXT_COLUMNS if c != "chain_input"):
            broken_lines += 1
        prev = e["prev_hash"]
        if key not in heads:
            if prev is not None:
                failures.append(f"genesis row {e['id']} has non-NULL prev_hash")
        elif prev != heads[key]:
            failures.append(
                f"chain break at {e['id']}: prev_hash {str(prev)[:16]}... != prior row_hash {heads[key][:16]}... (row deleted or reordered?)"
            )
        heads[key] = row_hash

    print(f"chained rows verified: {chained} | unchained (evaluation/legacy): {unchained} | chains: {len(heads)}")
    unknown = sorted({c for e in events for c in e} - KNOWN_COLUMNS)
    if unknown:
        say(f"note: this verifier does not know the column(s) {json.dumps(unknown)}: not compared with the hashed text")
    if failures:
        print("FAIL:")
        for f in failures:
            say(f" - {f}")
        return 1
    if broken_lines:
        print(f"note: {broken_lines} chained event(s) hold a line break in a free text. Their hashed text is intact; where one column ends and the next begins is not proven for them, read chain_input")
    print("CONSENT CHAIN VALID - no deletion, alteration, or reordering detected within the export")
    return 0


if __name__ == "__main__":
    sys.exit(main())
