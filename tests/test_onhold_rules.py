#!/usr/bin/env python3
"""On hold or All widens only the status line in the five alert-backed rules.

The baseline queries come from git (FILTERS_BASE, default the last commit that changed the rule text on
purpose). The expected query includes the later description formatting. With either option on,
only the status line differs from that default.

Run:  python3 tests/test_onhold_rules.py
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from arm_query import render  # noqa: E402

REPO = os.environ.get("FILTERS_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = os.environ.get("FILTERS_BASE", "a509a27330a4837f54468df67a36f89a47efccf0")
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]
OLD_LINE = '| where toupper(Status) == "OPEN"'
NEW_LINE = '| where toupper(Status) in ("OPEN", "INVESTIGATING", "PENDING_INFO", "LEGAL_REVIEW", "VENDOR_ASSESSMENT")'
HARD_BREAK = r'| extend DescriptionBody = replace_regex(DescriptionBody, @"([^ \n]) ?\n([^\n])", strcat(@"\1  ", "\n", @"\2"))'
LINE_FORMAT = "\n".join((
    r'| extend DescriptionBody = replace_string(DescriptionBody, "\r\n", "\n")',
    '// A second pass covers adjacent one-character lines.',
    HARD_BREAK, HARD_BREAK,
)) + "\n"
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
    old_text = subprocess.run(["git", "-C", os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "show", f"{BASE}:{rel}"], capture_output=True, text=True, check=True).stdout
    old = [
        render(q, False).replace("| extend DescriptionLink", LINE_FORMAT + "| extend DescriptionLink")
        .replace("substring(DescriptionBody, 0, toint(KeepChars))",
                 r'trim_end(@"\n+", substring(DescriptionBody, 0, toint(KeepChars)))')
        for q in queries(json.loads(old_text))
    ]
    if len(now) != 5 or len(old) != 5:
        failures.append(f"{rel}: expected 5 rule queries, found {len(now)} now and {len(old)} before")
        continue
    for i, (n, o) in enumerate(zip(now, old)):
        if o.count(OLD_LINE) != 1:
            failures.append(f"{rel} rule {i}: old query has {o.count(OLD_LINE)} status lines")
        for on_hold, all_statuses in ((False, False), (True, False), (False, True), (True, True)):
            selection = f"ImportOnHold={on_hold}, ImportAllStatuses={all_statuses}"
            query = render(n, on_hold, all_statuses)
            expected = o.replace(OLD_LINE, NEW_LINE) if on_hold or all_statuses else o
            if query != expected:
                failures.append(f"{rel} rule {i}: unexpected query with {selection}")

if failures:
    print("ON HOLD RULES CHECK FAILED")
    for f in failures:
        print("  - " + f)
    sys.exit(1)
print("On hold rules: 5 rules x 2 templates x 4 selections, only the status line widens and excludes Closed.")
