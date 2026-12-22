#!/usr/bin/env python3
"""SOCRadar_Alarms_CL keeps every alarm field; only keys named as secrets leave.

The DCR transform is read from the templates and its key lists and key regex are applied to
synthetic alarms. Nothing here searches free text: a mail address or the word "password" in
a title or in alarm_text must never remove a column.

Run:  python3 tests/test_alarm_field_loss.py
"""
import json
import os
import re
import sys

REPO = os.environ.get("FIELD_LOSS_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"root": "azuredeploy.json", "infrastructure": "Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json"}
NAMED = ["password", "credential_details", "source_full_content", "matched_fragment", "secret_match_text", "email"]
WORDS = ["password", "passwd", "pwd", "api_key", "apikey", "private_key", "auth_token", "bearer_token", "access_key"]
failures = []
checks = 0


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        failures.append(msg)


def alarms_dcr(template):
    return next(r for r in template["resources"]
                if r["type"] == "Microsoft.Insights/dataCollectionRules" and "AlarmsDcrName" in r["name"])


def alarms_table(template):
    return next(r for r in template["resources"]
                if r["type"] == "Microsoft.OperationalInsights/workspaces/tables" and "AlarmsTableName" in r["name"])


def policy(kql):
    """Pull the payload list and the secret-key regex out of the transform text."""
    lists = re.findall(r"bag_remove_keys\((\w+), parse_json\('(\[.*?\])'\)\)", kql)
    by_target = {t: json.loads(l) for t, l in lists}
    rx = re.search(r"extract_all\(@'(.*?)', tostring\(_c\)\)", kql)
    return by_target.get("AlarmPayload", []), re.compile(rx.group(1)) if rx else None


def apply(kql, alarm):
    """What the transform does to one alarm, as far as it can be read from its text."""
    payload_gone, detector = policy(kql)
    content = alarm.get("content") or {}
    hits = detector.findall(json.dumps(content, separators=(",", ":"), ensure_ascii=False)) if detector else []
    # Content = bag_remove_keys(_c, _n) removes a TOP-LEVEL key by exact name; a nested one stays.
    kept = {k: v for k, v in content.items() if k not in hits}
    # ContentRemovedKeys lists the first 16 distinct hits that exist at the top level.
    removed = []
    for h in hits[:16]:
        if content.get(h) is not None and h not in removed:
            removed.append(h)
    details = {k: v for k, v in alarm.items() if k not in payload_gone}
    return {"Content": kept, "AlarmDetails": details, "ContentRemovedKeys": removed,
            "Title": alarm["title"], "AlarmText": alarm["text"], "AlarmPayload": alarm}


def alarm(content=None, title="synthetic title", text="synthetic text", **top):
    base = {"alarm_id": 1, "status": "OPEN", "alarm_risk_level": "LOW", "alarm_text": text,
            "alarm_type_details": {}, "alarm_asset": "a", "date": "d", "tags": [], "content": content or {},
            "title": title, "text": text}
    base.update(top)
    return base


for label, rel in FILES.items():
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        template = json.load(f)
    flow = alarms_dcr(template)["properties"]["dataFlows"][0]
    kql = flow["transformKql"]
    columns = {c["name"]: c["type"] for c in alarms_table(template)["properties"]["schema"]["columns"]}
    for name, typ in (("Content", "dynamic"), ("AlarmDetails", "dynamic"), ("ContentRemovedKeys", "dynamic"),
                      ("ContentTruncated", "boolean")):
        check(columns.get(name) == typ, f"{label}: table column {name} ({typ}) is missing")
    for name in ("Title", "AlarmText", "AlarmPayload", "IoCIp1", "IoCDomain1", "IoCUrl1"):
        check(name in columns, f"{label}: existing column {name} must stay")

    payload_gone, detector = policy(kql)
    check(detector is not None, f"{label}: the secret-key detector is missing")
    check(detector is not None and detector.pattern.startswith("(?i)"),
          f"{label}: the secret-key detector must be case-insensitive")
    check(detector is not None and detector.pattern.endswith('"\\s*:'),
          f"{label}: the detector must match key names (a quote and a colon), never values")
    # Nothing may blank Title, AlarmText, AlarmPayload or an IoC column, or shorten AlarmText.
    check(not re.search(r"\b(?:Title|AlarmText|IoC\w+)\s*=\s*iff", kql), f"{label}: a free-text column is conditionally blanked")
    check(not re.search(r"\bAlarmText\b", kql) and not re.search(r"extend (?:Title|IoC\w+) =", kql),
          f"{label}: the transform must not touch AlarmText, Title or the IoC columns")
    check("matches regex" not in kql and not re.search(r"extract_all\([^)]*(?:AlarmText|Title)", kql),
          f"{label}: the transform must not search free text")
    pairs = re.findall(r"'alarm_text', (AlarmPayload\['alarm_text'\]|[^,]+\)?),", kql)
    check(pairs and all(p == "AlarmPayload['alarm_text']" for p in pairs) and "alarm_text" not in re.sub(r"'alarm_text', AlarmPayload\['alarm_text'\]|\"alarm_text\"", "", kql),
          f"{label}: AlarmPayload keeps alarm_text whole, it is copied without any function around it")
    check(" where " not in kql, f"{label}: the transform must not drop rows")
    check("extend ContentRemovedKeys = array_concat(" in kql and kql.count("pack_array(tostring(_n[") == 16,
          f"{label}: ContentRemovedKeys must test 16 candidate positions")
    check("isnotnull(_c[tostring(_n[0])])" in kql, f"{label}: ContentRemovedKeys must list only keys that exist at the top level")
    check(re.search(r"AlarmPayload = pack\('alarm_id'", kql) is not None, f"{label}: the AlarmPayload pack must stay")

    # new top-level and new content fields pass untouched
    r = apply(kql, alarm({"brand_new_content_field": {"a": 1}}, brand_new_top_field=[1, 2]))
    check(r["Content"] == {"brand_new_content_field": {"a": 1}} and r["ContentRemovedKeys"] == [],
          f"{label}: a new content field must pass")
    check(r["AlarmDetails"].get("brand_new_top_field") == [1, 2] and "content" not in r["AlarmDetails"],
          f"{label}: a new top-level field must reach AlarmDetails")
    for k in ("history", "notes", "extra", "alarm_response", "alarm_assignees", "alarm_related_entities",
              "alarm_related_assets", "notification_id", "last_notification_date", "is_approved", "approved_by"):
        check(k not in payload_gone, f"{label}: {k} must not be dropped from AlarmDetails")
    check("alarm_text" in payload_gone and "tags" in payload_gone, f"{label}: AlarmPayload fields stay out of AlarmDetails")

    # every one of the six named keys goes, in lower, Title and UPPER case, and is listed by its own name
    for name in NAMED:
        for form in (name, name.title(), name.upper()):
            r = apply(kql, alarm({form: "x", "safe_sibling": 1}))
            check(r["Content"] == {"safe_sibling": 1} and r["ContentRemovedKeys"] == [form],
                  f"{label}: named key {form} must leave Content and be listed")
    # every word of the detector removes a top-level key that contains it, in any case
    for word in WORDS:
        for form in (word, word.upper(), "x_" + word.title() + "_y"):
            r = apply(kql, alarm({form: "x", "safe_sibling": 1}))
            check(r["Content"] == {"safe_sibling": 1} and r["ContentRemovedKeys"] == [form],
                  f"{label}: a key containing {word} ({form}) must leave Content and be listed")
    # near misses stay
    r = apply(kql, alarm({"secret_type": "api", "secret_detected": True, "xemailx": 1, "e_mail": 1, "emails": 1}))
    check(len(r["Content"]) == 5 and r["ContentRemovedKeys"] == [], f"{label}: near-miss key names must stay")

    # an e-mail address or the word password in free text takes nothing away
    r = apply(kql, alarm({"k": 1}, title="leak for someone@example.invalid password", text="password someone@example.invalid"))
    check(r["Content"] == {"k": 1} and r["Title"] and r["AlarmText"] and r["AlarmPayload"] and r["ContentRemovedKeys"] == [],
          f"{label}: free text with a mail address or 'password' must lose nothing")
    r = apply(kql, alarm({"description": "the password was reset by a@example.invalid"}))
    check(r["Content"] == {"description": "the password was reset by a@example.invalid"} and r["ContentRemovedKeys"] == [],
          f"{label}: a password word in a value must neither blank Content nor be reported as a key")
    # AlarmText keeps its full length
    r = apply(kql, alarm({"k": 1}, text="t" * 4000))
    check(len(r["AlarmText"]) == 4000, f"{label}: AlarmText must keep its length")

    # a nested one is a known limit: it stays, Content is never emptied, and it is NOT listed as removed
    r = apply(kql, alarm({"outer": {"user_password": "x", "Password": "x"}, "k": 1}))
    check(r["Content"] == {"outer": {"user_password": "x", "Password": "x"}, "k": 1} and r["ContentRemovedKeys"] == [],
          f"{label}: a nested password-like key must stay and must not be listed as removed")
    # the same name at the top level and nested: the top-level one goes, it is listed once
    r = apply(kql, alarm({"Password": "x", "outer": {"Password": "x"}, "k": 1}))
    check(r["Content"] == {"outer": {"Password": "x"}, "k": 1} and r["ContentRemovedKeys"] == ["Password"],
          f"{label}: a top-level key goes once even when the same name is nested")
    # more than 16 hits ahead of a top-level key: the key still leaves Content, only the name list can miss it
    r = apply(kql, alarm({"list": [{"Password": "x"}] * 20, "User_Password": "x", "k": 1}))
    check("User_Password" not in r["Content"] and "k" in r["Content"], f"{label}: a top-level key must leave Content even behind many nested hits")
    # Content is assigned without a condition: a conditional assignment returned null in the live DCR
    check("extend Content = _cc" in kql, f"{label}: Content must be assigned unconditionally")
    check("_cc = bag_remove_keys(_c, _n)" in kql, f"{label}: Content must be the content bag minus the detected keys")
    for col in ("Content", "AlarmDetails", "ContentRemovedKeys", "ContentTruncated"):
        check(not re.search(r"extend " + col + r" = (?:iff|case|iif)\(", kql), f"{label}: {col} must not be assigned through iff/case")
    check("replace_regex" not in kql and "set_difference" not in kql and "bag_keys" not in kql,
          f"{label}: replace_regex, set_difference and bag_keys are rejected by the live DCR")

    # oversize is visible, not silent
    check(re.search(r"ContentTruncated = \(strlen\(tostring\(Content\)\) > 64000 or strlen\(tostring\(AlarmDetails\)\) > 64000 "
                    r"or strlen\(tostring\(AlarmPayload\)\) > 64000\)", kql) is not None,
          f"{label}: ContentTruncated must flag a value over the 64 KB field limit")
    check(len(kql) < 15360, f"{label}: transform is {len(kql)} chars, the limit is 15360")

if failures:
    print("ALARM FIELD LOSS CHECK FAILED\n")
    for item in failures:
        print("  - " + item)
    print(f"\n{len(failures)} problem(s) in {checks} checks.")
    sys.exit(1)
print(f"Alarm field loss: every field kept, only named secret keys leave, verified in {checks} checks.")
