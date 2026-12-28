#!/usr/bin/env python3
"""
Changes the exports one column of one row at a time, leaves the hashed text
alone, and runs verify_audit_chain.py and verify_consent_chain.py on each. Each
change must fail on the row itself: a broken link at the next row is not
enough, because the last row of an export has none. The few changes that cannot
be seen are listed in unseen() with the reason.

  python3 fixtures/sweep-chain-columns.py
  python3 fixtures/sweep-chain-columns.py --audit export.json --consent export.json   # saved exports of your own, about 25 entries spread over each
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
REMOVED = object()


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERIFIERS = {"rows": load("verify_audit_chain"), "events": load("verify_consent_chain")}


def run(kind, text):
    """Exit code and output of a verifier; a crash is no answer."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as file:
        file.write(text)
    out, argv = io.StringIO(), sys.argv
    sys.argv = ["verify", file.name]
    try:
        with contextlib.redirect_stdout(out):
            code = VERIFIERS[kind].main()
    except Exception as exc:  # noqa: BLE001
        code = f"crash: {exc!r}"
    finally:
        sys.argv = argv
        os.unlink(file.name)
    return code, out.getvalue()


SWAPS = {
    "environment": ["test", "live", "unknown"], "status": ["success", "scope_denied", "token_revoked", "outcome_reported"],
    "event": ["granted", "connection_revoked", "evaluated_allow"], "actor": ["user", "app"], "caller_class": ["in_app_ai"],
    "outcome": ["executed", "failed", "unreported"], "status_class": ["2xx", "5xx"], "metadata": [{"note": 1}, 0, False],
}


def others(value, name):
    """The other values one column is given."""
    near = []
    if isinstance(value, str):
        near = [value + "x", value + "\n", " " + value, "", value.upper(), re.sub(r"\d(?=\D*$)", lambda d: str((int(d[0]) + 1) % 10), value)]
    elif isinstance(value, int):
        near = [value + 1, value - 1, str(value), float(value), 0, -1, True]
    elif value is None:
        near = ["x", "", 0]
    elif isinstance(value, dict):
        near = [{**value, "added": None}, *({k: v for k, v in value.items() if k != gone} for gone in value),
                *({**value, k: v} for k in value for v in ("other", None, [value[k]]) if v != value[k])]
    same = lambda v: v is not REMOVED and type(v) is type(value) and v == value  # noqa: E731
    return [v for v in [REMOVED, None, [value], {}, *SWAPS.get(name, []), *near] if not same(v)]


def show(value):
    return "removed" if value is REMOVED else json.dumps(value)[:60]


def put(row, column, value):
    if value is REMOVED:
        del row[column]
    else:
        row[column] = value


OUTCOME = ("outcome", "outcome_for", "status_class")


def unseen(kind, row, column, value):
    """Why this change cannot be seen, or None."""
    old = row[column]
    empty = (None, "")
    if column not in VERIFIERS[kind].KNOWN_COLUMNS:
        return "a column the verifier does not know: it says so and compares nothing"
    if value is REMOVED:
        return None
    if row["row_hash"] is not None:
        if column == "environment" and kind == "rows":
            return "null is hashed as unknown" if old in (None, "unknown") and value in (None, "unknown") else None
        if column not in OUTCOME + ("metadata", "prev_hash") and old in empty and value in empty:
            return "null and an empty text are one text in chain_input"
        if column == "outcome_for" and isinstance(value, str) and isinstance(old, str) and value.lower() == old.lower():
            return "one UUID in two spellings"
        if column == "outcome" and old in (None, "unreported") and value in (None, "unreported"):
            return "a marker the hash does not cover; both say that nothing was reported"
        return None
    # No hash covers this row: only its form can be checked, that it claims no
    # place in the chain, and that it is no outcome report.
    if column in ("chain_seq", "prev_hash", "row_hash", "chain_input", "app_id"):
        return None
    if column == "metadata":
        return "no hash covers this row"
    if not (value is None or isinstance(value, str)) or (column in ("id", "event") and not value):
        return None
    if column == "outcome":
        return "no hash covers this row" if value in (None, "unreported") else None
    if column in ("outcome_for", "status_class"):
        return None if value is not None else "no hash covers this row"
    return None if column == "status" and value == "outcome_reported" else "no hash covers this row"


wrong, seen, passed = [], 0, 0


def expect(what, kind, doc, named=None):
    """The changed document must be refused, and on the row `named`."""
    global seen, passed
    code, out = run(kind, doc if isinstance(doc, str) else json.dumps(doc))
    on_row = named is None or code == 2 or any(
        named in line and not line.startswith(" - chain break") for line in out.splitlines() if line.startswith(" - "))
    if code in (1, 2):
        seen += 1
    if code not in (1, 2) or not on_row:
        wrong.append(f"{what}: {code if code not in (1, 2) else 'refused, the row is not named'}")


def sweep(name, doc, kind, step=1):
    global passed
    code, out = run(kind, json.dumps(doc))
    if code != 0:
        wrong.append(f"{name}, unchanged but written again by this script: {code}\n{out[:2000]}")
        return 0
    for i in range(0, len(doc[kind]), step):
        row = doc[kind][i]
        for column in row:
            for value in others(row[column], column):
                changed = copy.copy(row)
                put(changed, column, value)
                rows = list(doc[kind])
                rows[i] = changed
                what = f"{name} entry {i} {column} = {show(value)}"
                reason = unseen(kind, row, column, value)
                if reason:
                    code, out = run(kind, json.dumps({**doc, kind: rows}))
                    passed += code == 0
                    # A reason that no longer holds is a list to correct.
                    if code != 0 and row["row_hash"] is not None:
                        wrong.append(f"{what}: refused, although listed as not seen ({reason})")
                else:
                    label = changed.get("id") if isinstance(changed.get("id"), str) else row["id"]
                    expect(what, kind, {**doc, kind: rows}, label.replace("\n", "\\u000a"))
    return len(range(0, len(doc[kind]), step))


def fixture(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as file:
        return json.load(file)


def rechain(row, kind, **columns):
    """The row with other columns and a hash that fits them: what the service
    would have stored."""
    row = {**row, **columns}
    names = VERIFIERS[kind].HASHED_COLUMNS
    time = VERIFIERS[kind].micros(row["timestamp" if kind == "rows" else "created_at"])
    row["chain_input"] = "\n".join(["v1", *(("unknown" if c == "environment" and kind == "rows" else "") if row[c] is None else str(row[c]) for c in names),
                                    "" if row["metadata"] is None else json.dumps(row["metadata"]), time, row["prev_hash"] or ""])
    row["row_hash"] = hashlib.sha256(row["chain_input"].encode()).hexdigest()
    return row


args = sys.argv[1:]
if args:
    kinds = {"--audit": "rows", "--consent": "events"}
    if len(args) % 2 or any(flag not in kinds for flag in args[::2]):
        sys.exit("usage: sweep-chain-columns.py [--audit export.json] [--consent export.json]")
    for flag, path in zip(args[::2], args[1::2]):
        kind = kinds[flag]
        with open(path, encoding="utf-8") as file:
            text = file.read()
        # As it is, before Python reads its numbers and writes them again.
        code, out = run(kind, text)
        if code != 0:
            wrong.append(f"{os.path.basename(path)} unchanged: {code}\n{out[:2000]}")
            continue
        own = json.loads(text)
        own = own if isinstance(own, dict) else {kind: own}
        step = max(1, len(own[kind]) // 25)
        done = sweep(os.path.basename(path), own, kind, step)
        print(f"{os.path.basename(path)}: {done} of {len(own[kind])} entries changed")
else:
    for name in ("audit-export-valid.json", "audit-export-anchored.json", "summary-audit-export-both-environments.json", "summary-audit-export-legacy.json"):
        sweep(name, fixture(name), "rows")
    for name in ("consent-export-valid.json", "summary-ledger.json", "revocation-ledger.json"):
        sweep(name, fixture(name), "events")

    audit, consent = fixture("summary-audit-export.json"), fixture("consent-export-valid.json")
    for kind, doc, free in (("rows", audit, "user_intent"), ("events", consent, "app_user_id")):
        last = doc[kind][-1]
        one = lambda row: {**doc, kind: [row]}  # noqa: E731,B023
        start = {**last, "prev_hash": None}

        def accept(what, document, line=None):
            code, out = run(kind, document if isinstance(document, str) else json.dumps(document))  # noqa: B023
            if code != 0 or (line and line not in out):
                wrong.append(f"{kind}: {what}: {code}\n{out}")

        accept("a bare list", json.dumps(doc[kind]))
        accept("a line break in a free text is told", one(rechain(start, kind, **{free: "one\ntwo"})), "line break")
        accept("text beyond ASCII", one(rechain(start, kind, **{free: "café \U0001f525 "})))
        # A later column of the service: told, never read as compared, and no failure.
        for more in ("action_session_id", "a, b", "one\nAUDIT CHAIN VALID"):
            accept(f"a column it does not know, {more[:8]!r}", {**doc, kind: doc[kind][:-1] + [{**last, more: "x"}]},
                   f"does not know the column(s) {json.dumps([more])}: not compared")
        sweep(f"{kind}, one more column", {**doc, kind: [{**row, "action_session_id": "as_1"} for row in doc[kind][:2]]}, kind)
        code, out = run(kind, json.dumps(doc))
        if "does not know" in out:
            wrong.append(f"{kind}: a known column is called unknown\n{out}")
        fixed = VERIFIERS[kind].NO_LINE_BREAK
        for column in fixed:
            expect(f"{kind}: a line break in {column}", kind, one(rechain(start, kind, **{column: "a\nb"})), "a\\u000ab" if column == "id" else last["id"])
        # The numbers of the metadata: the service sends 1.0 as 1; true is no 1.
        meta = rechain(start, kind, metadata={"n": 1, "f": 1.0, "deep": [{"ok": True}]})
        accept("1.0 sent as 1", one({**meta, "metadata": {"n": 1, "f": 1, "deep": [{"ok": True}]}}))
        for other in ({"n": True, "f": 1, "deep": [{"ok": True}]}, {"n": 1, "f": 1, "deep": [{"ok": 1}]}, {"n": "1", "f": 1, "deep": [{"ok": True}]}):
            expect(f"{kind}: metadata {other}", kind, one({**meta, "metadata": other}), last["id"])
        # Exact, also where 64-bit floating point is not; what the service sends for such a number passes.
        big = rechain(start, kind, metadata={"n": 9007199254740992, "d": 0.1})
        for other in ({"n": 9007199254740993, "d": 0.1}, {"n": 9007199254740992, "d": "0.1"}):
            expect(f"{kind}: metadata {other}", kind, one({**big, "metadata": other}), last["id"])
        expect(f"{kind}: a decimal that rounds to the same", kind, json.dumps(one(big)).replace('"d": 0.1}', '"d": 0.10000000000000000001}', 1), last["id"])
        odd = rechain(start, kind, metadata={"n": 9007199254740993})
        long = rechain(start, kind, metadata={"n": 1000000000000000128})
        accept("a whole number the service spells shorter", one({**long, "metadata": {"n": 1000000000000000100}}))
        accept("the exact number", one(odd))
        accept("the nearest number the service can send", one({**odd, "metadata": {"n": 9007199254740992}}))
        expect(f"{kind}: another number near it", kind, one({**odd, "metadata": {"n": 9007199254740994}}), last["id"])
        nameless = rechain(start, kind, environment=None)
        accept("no environment", one(nameless))
        # Hidden from the chain: the hash taken off, alone and with every chain field.
        chain_fields = [c for c in ("chain_seq", "prev_hash", "row_hash", "chain_input") if c in last]
        expect(f"{kind}: the last row without its hash", kind, {**doc, kind: doc[kind][:-1] + [{**last, "row_hash": None}]}, last["id"])
        expect(f"{kind}: the last row without any chain field", kind, {**doc, kind: doc[kind][:-1] + [{**last, **dict.fromkeys(chain_fields)}]}, last["id"])
        if kind == "rows":
            expect("rows: the same, its environment taken off", kind, {**doc, kind: doc[kind][:-1] + [{**last, **dict.fromkeys(chain_fields), "environment": None}]}, last["id"])
        # What is no export: said, never a crash.
        text = json.dumps(doc)
        for bad in ("", "[1]", "[null]", "{}", '{"%s": 1}' % kind, '{"%s": {}}' % kind, "null", "7", text + text, text.replace('"id"', '"id": "first", "id"', 1),
                    json.dumps({**doc, "format_version": "2"}), json.dumps({**doc, "app_id": "app_other"}), "[" * 100000, '{"%s": [NaN]}' % kind):
            expect(f"{kind}: {bad[:40]!r}", kind, bad)
        expect(f"{kind}: half a surrogate pair", kind, one({**last, "chain_input": last["chain_input"] + "\ud800"}), last["id"])
        # A name from the export cannot print a line of its own.
        _, out = run(kind, json.dumps(one({**last, "id": "x\n%s CHAIN VALID" % ("AUDIT" if kind == "rows" else "CONSENT")})))
        if re.search("^(AUDIT|CONSENT) CHAIN VALID", out, re.M):
            wrong.append(f"{kind}: an id printed a line of its own")

for line in wrong[:60]:
    print("NOT AS EXPECTED:", line)
print(f"{seen} changes refused, {passed} cannot be seen and passed, {len(wrong)} not as expected")
sys.exit(1 if wrong else 0)
