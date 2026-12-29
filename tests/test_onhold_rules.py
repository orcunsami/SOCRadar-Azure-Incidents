#!/usr/bin/env python3
"""On hold or All widens only the status line in the five alert-backed rules.

The historic query fixes the filtering and classification prefix. The field readers and
description are checked separately. With either option on, only the status line may
differ from the current default query.

Run:  python3 tests/test_onhold_rules.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from arm_query import render  # noqa: E402

REPO = os.environ.get("FILTERS_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "onhold_baseline_queries.json")
with open(BASELINE_PATH, encoding="utf-8") as baseline_file:
    BASELINE = json.load(baseline_file)
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]
OLD_LINE = '| where toupper(Status) == "OPEN"'
NEW_LINE = '| where toupper(Status) in ("OPEN", "INVESTIGATING", "PENDING_INFO", "LEGAL_REVIEW", "VENDOR_ASSESSMENT")'
OLD_ALARM_URL = ('| extend AlarmUrl = strcat("https://platform.socradar.com/app/company/", CompanyId, '
                 '"/alarm-management?tab=approved&field=alarmId&operator=equals&value=", AlarmId)')
NEW_ALARM_URL = ('| extend AlarmUrl = strcat("https://platform.socradar.com/app/company/", CompanyId, '
                 '"/alarm-management?tab=", iff(tostring(column_ifexists("AlarmPayload", '
                 'parse_json("{}"))[\'is_approved\']) =~ "false", "potential", "approved"), '
                 '"&field=alarmId&operator=equals&value=", AlarmId)')
failures = []


def queries(template):
    out = []
    for res in template["resources"]:
        tpl = res.get("properties", {}).get("template")
        for inner in (tpl.get("resources", []) if isinstance(tpl, dict) else []):
            q = inner.get("properties", {}).get("query") if isinstance(inner, dict) else None
            if q:
                out.append(q)
    return out


for rel in FILES:
    now = queries(json.load(open(os.path.join(REPO, rel), encoding="utf-8")))
    old = BASELINE[rel]
    if len(now) != 5 or len(old) != 5:
        failures.append(f"{rel}: expected 5 rule queries, found {len(now)} now and {len(old)} before")
        continue
    for i, (n, o) in enumerate(zip(now, old)):
        default = render(n, False, False)
        old_prefix = o.split("| extend MonitoredAsset", 1)[0].replace(OLD_ALARM_URL, NEW_ALARM_URL)
        new_prefix = default.split("| extend AlarmFields", 1)[0]
        if old_prefix != new_prefix or default.count(OLD_LINE) != 1:
            failures.append(f"{rel} rule {i}: default filtering and classification must match the baseline")
        for on_hold, all_statuses in ((False, False), (True, False), (False, True), (True, True)):
            selection = f"ImportOnHold={on_hold}, ImportAllStatuses={all_statuses}"
            query = render(n, on_hold, all_statuses)
            expected = default.replace(OLD_LINE, NEW_LINE) if on_hold or all_statuses else default
            if query != expected:
                failures.append(f"{rel} rule {i}: unexpected query with {selection}")

if failures:
    print("ON HOLD RULES CHECK FAILED")
    for f in failures:
        print("  - " + f)
    sys.exit(1)
print("On hold rules: 5 rules x 2 templates x 4 selections, only the status line widens and excludes Closed.")
