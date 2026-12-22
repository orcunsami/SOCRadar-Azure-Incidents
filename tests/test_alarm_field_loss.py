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
    """Pull the removal lists and the nested-key regex out of the transform text."""
    lists = re.findall(r"bag_remove_keys\((\w+), parse_json\('(\[.*?\])'\)\)", kql)
    by_target = {t: json.loads(l) for t, l in lists}
    rx = re.search(r"extract_all\(@'(.*?)', tostring\(_cc\)\)", kql)
    return by_target.get("_c", []), by_target.get("AlarmPayload", []), re.compile(rx.group(1)) if rx else None


def apply(kql, alarm):
    hidden, payload_gone, nested = policy(kql)
    content = alarm.get("content") or {}
    kept = {k: v for k, v in content.items() if k not in hidden}
    removed = [k for k in hidden if content.get(k) is not None]
    hits = nested.findall(json.dumps(kept, separators=(",", ":"), ensure_ascii=False)) if nested else []
    if hits:
        # Content = bag_remove_keys(_cc, _n): a top-level key named like a secret goes, a nested one stays
        removed += hits
        kept = {k: v for k, v in kept.items() if k not in hits}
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

    hidden, payload_gone, nested = policy(kql)
    check(sorted(hidden) == sorted(["password", "credential_details", "source_full_content",
                                     "matched_fragment", "secret_match_text", "email"]),
          f"{label}: the named secret keys changed: {hidden}")
    check(nested is not None, f"{label}: the nested secret-key detector is missing")
    # Nothing may blank Title, AlarmText, AlarmPayload or an IoC column.
    check(not re.search(r"\b(?:Title|AlarmText|IoC\w+)\s*=\s*iff", kql), f"{label}: a free-text column is conditionally blanked")
    check("matches regex" not in kql and not re.search(r"extract_all\([^)]*(?:AlarmText|Title)", kql),
          f"{label}: the transform must not search free text")
    check(" where " not in kql, f"{label}: the transform must not drop rows")
    check("ContentRemovedKeys = array_concat(_rk, _n)" in kql, f"{label}: removed top-level keys must be listed in ContentRemovedKeys")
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

    # a named secret key goes, with its safe sibling kept and its name listed
    r = apply(kql, alarm({"password": "x", "safe_sibling": 1, "email": "x"}))
    check(r["Content"] == {"safe_sibling": 1} and r["ContentRemovedKeys"] == ["password", "email"],
          f"{label}: password must leave by name and be listed")

    # an e-mail address or the word password in free text takes nothing away
    r = apply(kql, alarm({"k": 1}, title="leak for someone@example.invalid password", text="password someone@example.invalid"))
    check(r["Content"] == {"k": 1} and r["Title"] and r["AlarmText"] and r["AlarmPayload"] and r["ContentRemovedKeys"] == [],
          f"{label}: free text with a mail address or 'password' must lose nothing")
    r = apply(kql, alarm({"description": "the password was reset by a@example.invalid"}))
    check(r["Content"] == {"description": "the password was reset by a@example.invalid"} and r["ContentRemovedKeys"] == [],
          f"{label}: a password word in a value must neither blank Content nor be reported as a key")

    # an unknown top-level password-like KEY leaves Content by name; the other keys stay
    r = apply(kql, alarm({"user_password": "x", "api_key": 12345, "k": 1}))
    check(r["Content"] == {"k": 1} and r["ContentRemovedKeys"] == ["user_password", "api_key"]
          and r["Title"] and r["AlarmText"] and r["AlarmPayload"] and r["AlarmDetails"],
          f"{label}: a top-level password-like key must leave Content by name and be listed")
    # a nested one is a known limit: Content is never emptied for it, the name is still reported
    r = apply(kql, alarm({"outer": {"user_password": "x"}, "k": 1}))
    check(r["Content"] == {"outer": {"user_password": "x"}, "k": 1} and "user_password" in r["ContentRemovedKeys"],
          f"{label}: a nested password-like key must not empty Content and must be named")
    # Content is assigned without a condition: a conditional assignment returned null in the live DCR
    check("extend Content = bag_remove_keys(_cc, _n)" in kql, f"{label}: Content must be assigned unconditionally")
    for col in ("Content", "AlarmDetails", "ContentRemovedKeys", "ContentTruncated"):
        check(not re.search(r"extend " + col + r" = (?:iff|case|iif)\(", kql), f"{label}: {col} must not be assigned through iff/case")
    check("replace_regex" not in kql and "set_difference" not in kql and "bag_keys" not in kql,
          f"{label}: replace_regex, set_difference and bag_keys are rejected by the live DCR")
    r = apply(kql, alarm({"secret_type": "api", "secret_detected": True}))
    check(r["Content"] == {"secret_type": "api", "secret_detected": True}, f"{label}: secret_type/secret_detected are not secrets")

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
