#!/usr/bin/env python3
"""Break the import filters one way at a time in a temp copy; tests/test_import_filters.py must fail each time.

Run:  python3 tests/mutate_import_filters.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]
PAIRS = [
    ("severities joined with a comma", "&severities=", ",severities="),
    ("status parameter renamed", "&status=", "&statuses="),
    ("ON_HOLD group loses a status", "VENDOR_ASSESSMENT", "VENDOR_X"),
    ("CLOSED group loses a status", "NOT_APPLICABLE", "NOT_APPLICABL"),
    ("rejected page is still counted as read", '"@length(body(\'Filter_Unexpected_Alarms\'))"', '"@length(createArray())"'),
    ("rejected page is still imported", "@if(equals(length(body('Filter_Unexpected_Alarms')), 0), coalesce(", "@if(equals(length(body('Filter_Unexpected_Alarms')), 9), coalesce("),
    ("filter sent to the backfill-free query again as queries", "&include_total_records=true@{parameters('ImportStatusQuery')}", "&include_total_records=true"),
    ("gate ignores the allowed list", "contains(parameters('ImportAllowedStatuses')", "contains(createArray('OPEN')"),
    ("all severities selected still sends the filter", "[and(parameters('ImportCritical'), parameters('ImportHigh'), parameters('ImportMedium'), parameters('ImportLow'), parameters('ImportInfo'))]", "[and(parameters('ImportCritical'), parameters('ImportHigh'), parameters('ImportMedium'), parameters('ImportLow'), not(parameters('ImportInfo')))]"),
]


def run(root):
    env = dict(os.environ, FILTERS_REPO=root)
    return subprocess.run([sys.executable, os.path.join(REPO, "tests/test_import_filters.py")], env=env, capture_output=True, text=True).returncode


base = run(REPO)
if base != 0:
    sys.exit("baseline test already fails")
missed = []
for label, old, new in PAIRS:
    root = tempfile.mkdtemp(prefix="mutf-")
    try:
        hits = 0
        for rel in FILES:
            dst = os.path.join(root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            text = open(os.path.join(REPO, rel), encoding="utf-8").read()
            hits += text.count(old)
            open(dst, "w", encoding="utf-8").write(text.replace(old, new))
        if hits == 0:
            missed.append(f"{label}: pattern not found")
            continue
        code = run(root)
        print(("caught " if code else "MISSED ") + label)
        if not code:
            missed.append(label)
    finally:
        shutil.rmtree(root, ignore_errors=True)
if missed:
    print("\nNOT CAUGHT:", *missed, sep="\n  ")
    sys.exit(1)
print(f"\n{len(PAIRS)}/{len(PAIRS)} mutations caught")
