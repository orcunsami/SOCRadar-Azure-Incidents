#!/usr/bin/env python3
"""Run the template's own row expressions: no alarm row may take a shape Azure drops.

Azure answers 204 and keeps nothing when the two copies of the structured fields (AlarmDetails
and AlarmPayload) are large, long before 1,000,000 bytes when the values are short.
"""
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logicapp_eval  # noqa: E402

REPO = Path(os.environ.get("ALARM_SIZE_REPO", Path(__file__).resolve().parents[1]))
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
PATHS = {"Ingest_To_Custom_Table": "For_Each_Alarm", "Ingest_Alarm_Row": "For_Each_Alarm_AlertBacked"}
RELATED = ("alarm_related_assets", "alarm_related_entities", "related_assets", "related_entities")
AUDIT = {"Log_Audit_Event": "For_Each_Alarm", "Log_Enrichment_Failure": "For_Each_Alarm",
         "Log_Alarm_Ingested_Event": "For_Each_Alarm_AlertBacked"}
failures = []
checks = 0


def check(ok, msg):
    global checks
    checks += 1
    if not ok:
        failures.append(msg)


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def load(path):
    return json.loads((REPO / path).read_text(encoding="ascii"))


def rule_fields(doc):
    """(fields read from content or the top level, fields read from the top level) per the rules."""
    queries = [n["query"] for n in walk(doc) if isinstance(n.get("query"), str) and "AlarmFields" in n["query"]]
    merged, top = set(), set()
    for query in queries:
        merged |= set(re.findall(r"AlarmFields\[''([^']+)''\]", query))
        top |= set(re.findall(r"AlarmPayload\[''([^']+)''\]", query))
    return len(queries), merged, top


def byte_len(value):
    return len(logicapp_eval.text(value).encode("utf-8"))


def chain(doc, action, loop, alarm):
    """Evaluate every Compose the POST depends on, then the POST body. Returns (row, outputs)."""
    found = next(n for n in walk(doc) if isinstance(n.get(action), dict) and n[action].get("type") == "Http")
    order, name = [], action
    while True:
        before = [k for k in found[name].get("runAfter", {}) if k in found and found[k]["type"] == "Compose"
                  and "Alarm_Row" in k]
        if not before:
            break
        name = before[0]
        order.insert(0, name)
    outputs = {"Parse_AlertBacked_IoC_Arrays": {"ips": [], "domains": [], "urls": []}}
    context = {"items": {loop: alarm}, "parameters": {"CompanyId": "1000"}, "outputs": outputs, "variables": {}}
    for name in order:
        outputs[name] = logicapp_eval.evaluate(found[name]["inputs"], context)
    return logicapp_eval.evaluate(found[action]["inputs"]["body"], context)[0], outputs


def fill(size, make):
    """A list of make(k) whose JSON is about size bytes."""
    unit = byte_len([make(k) for k in range(100)]) / 100
    return [make(k) for k in range(int(size / unit))]


SHAPES = {
    "numbers": lambda k: {"a": k % 10, "b": k % 7, "c": True},
    "short": lambda k: {"user": "u%d" % k, "v": "abcdefghijkl"},
    "identity": lambda k: {"user": "u" * 18, "password": "p" * 10, "url": "h" * 32, "date": "2026-12-01"},
    "flat": lambda k: "abcdefghij%04d" % (k % 10000),
    "long": lambda k: {"user": "u%d" % k, "v": "x" * 1000},
}


def alarm(**extra):
    base = {"alarm_id": 7, "status": "OPEN", "alarm_risk_level": "HIGH", "date": "2026-01-01",
            "alarm_type_details": {"alarm_main_type": "Other", "alarm_sub_type": "X", "alarm_generic_title": "T"},
            "alarm_asset": "asset.example", "tags": ["t1"], "alarm_text": "text",
            "is_approved": False}
    base.update(extra)
    return base


def cases(merged):
    values = {f: "value-" + f for f in merged}
    for name, make in SHAPES.items():
        for kb in (350, 700, 950, 1200):
            yield "%s-%d" % (name, kb), alarm(content=dict(values, rows=fill(kb * 500, make)))
    short = SHAPES["short"]
    for field in RELATED + ("history", "notes", "extra", "alarm_assignees", "alarm_response", "unknown_field"):
        for kb in (330, 475):
            yield "%s-%d" % (field, kb), alarm(content=dict(values), **{field: fill(kb * 1000, short)})
    yield "several", alarm(content={"rows": fill(300_000, short)}, alarm_related_assets=fill(300_000, short),
                           alarm_related_entities=fill(300_000, short), history=fill(300_000, short))
    yield "one-string", alarm(content="c" * 700_000)
    yield "one-string-over", alarm(content="c" * 1_200_000)
    yield "text-700", alarm(content=dict(values), alarm_text="T" * 700_000)
    yield "text-1200", alarm(content=dict(values), alarm_text="T" * 1_200_000)
    yield "list-content", alarm(content=fill(475_000, short), score="9")
    yield "string-content-json", alarm(content='{"rows":"' + "c" * 600_000 + '"}', score="9")
    yield "null-content", alarm(content=None, alarm_text="T" * 800_000, score="9")
    yield "unicode", alarm(content=dict(values, rows=["\u4e00" * 1000] * 200),
                           alarm_related_assets=["\u4e00" * 1000] * 200, alarm_text="\u4e00" * 63_000)
    yield "controls", alarm(content="\x01" * 400_000, alarm_text="\U0001f600\x00\\\"" * 100_000)
    # Two long CJK lists and a long text: shortened, yet every value stays under the DCR's 64,000.
    yield "cjk-unflagged", alarm(content=dict(values), alarm_text="\u6f22" * 64_000,
                                 alarm_related_assets=["\u6f22" * 100] * 700, history=["\u6f22" * 100] * 700)
    # Every big field, every rule field and both titles full at once, at the worst bytes per character.
    # A control character takes 6 bytes in JSON.
    for tag, unit in (("cjk", "\u6f22"), ("quotes", "\\\""), ("controls", "\x01")):
        big = [unit * 100] * (70_000 // (100 * len(unit)))
        worst = alarm(content=dict({f: unit * (1000 // len(unit)) for f in merged}, rows=big),
                      alarm_text=unit * (65_000 // len(unit)), alarm_asset=unit * 600,
                      alarm_type_details={k: unit * 3000 for k in
                                          ("alarm_main_type", "alarm_sub_type", "alarm_generic_title")},
                      **{f: big for f in RELATED + ("history", "notes", "extra", "alarm_assignees",
                                                    "alarm_response")})
        yield tag + "-everything", worst
    # A rule field on both levels: content wins, as in the rule query.
    yield "both-levels", alarm(content=dict(values, rows=fill(400_000, short)), **{f: "top-" + f for f in merged})
    # Lands in the 65,000 step with one related field small enough to slip through as an object.
    yield "middle-step", alarm(content=dict(values), alarm_related_assets=fill(475_000, short),
                               history=fill(475_000, short), alarm_related_entities=fill(200_000, short))
    yield "big-rule-values", alarm(content={f: ["v" * 100] * 4000 for f in sorted(merged)[:3]})


def untouched_row(row, item):
    return (row["AlarmPayload"] == {k: v for k, v in item.items() if k != "alarm_text"}
            and row["AlarmText"] == item["alarm_text"])


def structured(row):
    """Bytes of the two structured copies Azure has to keep."""
    return 2 * byte_len(row["AlarmPayload"])


for path in TEMPLATES:
    doc = load(path)
    # The standalone Import template carries no analytic rules; the one-click template does.
    count, merged, top = rule_fields(load(TEMPLATES[0]))
    check(count == 5 and len(merged) >= 20 and "content" in top, "five rule queries were read")
    for action, loop in PATHS.items():
        for name, item in cases(merged):
            label = "%s %s %s" % (path, action, name)
            try:
                row, _ = chain(doc, action, loop, item)
            except Exception as error:  # an expression that fails in the run loses the alarm
                check(False, "%s: expression failed: %r" % (label, error))
                continue
            payload = row["AlarmPayload"]
            total = byte_len(row) + byte_len(payload)
            untouched = untouched_row(row, item)
            check("alarm_text" not in payload, label + ": payload has no second alarm_text")
            check(payload.get("row_shortened") is (None if untouched_row(row, item) else True),
                  label + ": row_shortened must mark exactly the shortened rows")
            check(payload.get("is_approved") is False, label + ": the alarm link needs is_approved")
            if untouched:
                check(structured(row) <= 600_000 and total <= 750_000,
                      "%s: full row sent with %d structured and %d total bytes" % (label, structured(row), total))
                continue
            check(total <= 900_000, "%s: shortened row and copy are %d bytes" % (label, total))
            containers = [v for v in payload.values() if isinstance(v, (dict, list))]
            check(2 * sum(byte_len(v) for v in containers) <= 600_000,
                  "%s: shortened row still carries large objects" % label)
            content = payload.get("content")
            check(row["AlarmText"] in (item["alarm_text"][:250_000], item["alarm_text"][:65_000]),
                  label + ": alarm_text is cut to 250,000 or 65,000 characters, never further")
            for field in RELATED + ("history", "notes", "extra", "alarm_assignees", "alarm_response"):
                if len(logicapp_eval.text(item.get(field))) > 20_000:
                    check(isinstance(payload.get(field), str), "%s: large %s is still an object" % (label, field))
            source = item.get("content") if isinstance(item.get("content"), dict) else {}
            fields = dict(payload, **(content if isinstance(content, dict) else {}))
            for field in sorted(merged):
                value = source.get(field, item.get(field))
                if value is None:
                    continue
                want = logicapp_eval.text(value)[:1000]
                check(logicapp_eval.text(fields.get(field))[:1000] == want, "%s: rule field %s lost" % (label, field))
            for field in ("alarm_asset", "tags"):
                check(logicapp_eval.text(payload.get(field))[:1000] == logicapp_eval.text(item[field])[:1000],
                      "%s: %s lost" % (label, field))
            for field in RELATED:
                if item.get(field):
                    check(bool(payload.get(field)), "%s: rule input %s lost" % (label, field))

        small = alarm(content={"score": "1"}, alarm_related_assets=[{"key": "ip", "value": "192.0.2.1"}])
        row, _ = chain(doc, action, loop, small)
        check(row["AlarmPayload"] == {k: v for k, v in small.items() if k != "alarm_text"}
              and row["AlarmText"] == "text", "%s %s: small row is unchanged" % (path, action))
        # Structured part just under 600,000 and a text that brings row and copy just under 750,000.
        both = alarm(content={"rows": fill(280_000, SHAPES["short"])})
        both["alarm_text"] = "T" * (749_000 - 2 * byte_len(both["content"]) - 2_000)
        check(590_000 < 2 * byte_len(both["content"]) < 600_000, "the combined case sits just under the limit")
        row, _ = chain(doc, action, loop, both)
        check(row["AlarmPayload"].get("content") == both["content"] and row["AlarmText"] == both["alarm_text"],
              "%s %s: short list plus long text below both limits stays whole" % (path, action))

    # An audit row over the 1 MB request limit is refused with HTTP 413 and lost.
    for action, loop in AUDIT.items():
        rows = [n[action]["inputs"]["body"][0] for n in walk(doc) if isinstance(n.get(action), dict)]
        check(len(rows) == 1, "%s: expected one %s" % (path, action))
        large = 0
        for name, item in cases(merged):
            label = "%s %s %s" % (path, action, name)
            full = logicapp_eval.evaluate(rows[0]["FullAlarmJson"], {"items": {loop: item}})
            check(byte_len(full) <= 610_000, "%s: audit copy is %d bytes" % (label, byte_len(full)))
            if byte_len(item) <= 600_000:
                check(full == item, label + ": the audit copy of an alarm that fits was changed")
            else:
                large += 1
                check(full == {"alarm_id": item["alarm_id"], "truncated_payload": logicapp_eval.text(item)[:65_000]},
                      label + ": the audit copy does not carry the start of the alarm")
        check(large >= 5, "%s %s: only %d large audit cases ran" % (path, action, large))

    for node in walk(doc["resources"]):
        flow = node.get("transformKql")
        if isinstance(flow, str) and "ContentTruncated" in flow:
            # tostring() of a missing key is "", so the flag is false, never null, on a whole row.
            check("or tostring(AlarmPayload['row_shortened']) =~ 'true')" in flow,
                  path + ": the DCR must flag every row the workflow shortened")
        for value in node.values():
            if isinstance(value, str) and value.startswith("@") and "Alarm_Row" in value:
                check(len(value) < 8192, path + ": row expression is under 8,192 characters")

if failures:
    print("ALARM ROW SIZE CHECK FAILED (%d of %d)" % (len(failures), checks))
    print(*failures[:60], sep="\n")
    sys.exit(1)
print("Alarm row size: %d checks passed." % checks)
