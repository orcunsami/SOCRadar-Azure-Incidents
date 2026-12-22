#!/usr/bin/env python3
"""Break the import filters one way at a time in a temp copy; tests/test_import_filters.py must fail each time.

Run:  python3 tests/mutate_import_filters.py
"""
import json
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
    ("rejected page is still imported", '"@body(\'Filter_Allowed_Alarms\')"', '"@coalesce(body(\'Parse_Page_Response\')?[\'data\']?[\'alarms\'], json(\'[]\'))"'),
    ("filter sent to the backfill-free query again as queries", "&include_total_records=true@{parameters('ImportStatusQuery')}", "&include_total_records=true"),
    ("gate ignores the allowed list", "contains(parameters('ImportAllowedStatuses')", "contains(createArray('OPEN')"),
    ("severity compared case-sensitively", "toUpper(coalesce(item()?['alarm_risk_level'], ''))", "coalesce(item()?['alarm_risk_level'], '')"),
    ("status compared case-sensitively", "toUpper(coalesce(item()?['status'], ''))", "coalesce(item()?['status'], '')"),
    ("an unknown severity makes the page unexpected", "contains(createArray('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'), toUpper(coalesce(item()?['alarm_risk_level'], ''))), ", ""),
    ("an unknown status makes the page unexpected", "contains(createArray('OPEN', 'INVESTIGATING', 'PENDING_INFO', 'LEGAL_REVIEW', 'VENDOR_ASSESSMENT', 'RESOLVED', 'FALSE_POSITIVE', 'DUPLICATE', 'PROCESSED_INTERNALLY', 'MITIGATED', 'NOT_APPLICABLE'), toUpper(coalesce(item()?['status'], ''))), ", ""),
    ("an unrecognised alarm leaves no audit mark", "not recognised", "recognised"),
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


def run_json(label, edit):
    root = tempfile.mkdtemp(prefix="mutf-")
    try:
        for rel in FILES:
            dst = os.path.join(root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            t = json.load(open(os.path.join(REPO, rel), encoding="utf-8"))
            edit(t)
            open(dst, "w", encoding="utf-8").write(json.dumps(t, indent=4, ensure_ascii=False))
        code = run(root)
        print(("caught " if code else "MISSED ") + label)
        if not code:
            missed.append(label)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def workflow_loop(t):
    w = next(r for r in t["resources"] if r["type"] == "Microsoft.Logic/workflows" and "Pagination_Loop" in r["properties"]["definition"]["actions"])
    return w["properties"]["definition"]["actions"]


def backfill_gets_filter(t):
    scope = workflow_loop(t)["Backfill_Missing_Entities"]
    for action in scope["actions"]["For_Each_Missing_Entity"]["actions"].values():
        if action["type"] == "Http":
            action["inputs"]["uri"] += "@{parameters('ImportStatusQuery')}"


def gate_drops_unknown(t):
    gate = workflow_loop(t)["Pagination_Loop"]["actions"]["For_Each_Alarm"]["actions"]["Check_If_Should_Import"]["expression"]["and"][0]
    gate["or"][2]["equals"][1] = True


run_json("the by-id backfill call carries the filter again", backfill_gets_filter)
run_json("the import gate drops an unknown status", gate_drops_unknown)

FORM = os.path.join(REPO, "createUiDefinition.json")
BARE = "not(steps('incidentSync').ImportOpen), not(steps('incidentSync').ImportOnHold)"
FORM_MUTATIONS = [
    ("form: bare and operator in a visible expression", BARE, "not(steps('incidentSync').ImportOpen) and not(steps('incidentSync').ImportOnHold)"),
    ("form: garbled visible expression", "[and(not(steps('incidentSync').ImportCritical)", "[@@and(not(steps('incidentSync').ImportCritical)"),
    ("form: blocker watches the wrong checkbox", "not(steps('incidentSync').ImportClosed))]", "not(steps('incidentSync').ImportLow))]"),
    ("form: blocker always visible", '"visible": "[and(not(steps(\'incidentSync\').ImportOpen)', '"visible": "[or(true(), not(steps(\'incidentSync\').ImportOpen)'),
]
for label, old, new in FORM_MUTATIONS:
    text = open(FORM, encoding="ascii").read()
    if old not in text:
        missed.append(f"{label}: pattern not found")
        continue
    tmp = tempfile.mkdtemp(prefix="mutf-")
    try:
        path = os.path.join(tmp, "form.json")
        open(path, "w", encoding="ascii").write(text.replace(old, new, 1))
        code = subprocess.run([sys.executable, os.path.join(REPO, "tests/test_deployment_form.py"), path], capture_output=True, text=True).returncode
        print(("caught " if code else "MISSED ") + label)
        if not code:
            missed.append(label)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if missed:
    print("\nNOT CAUGHT:", *missed, sep="\n  ")
    sys.exit(1)
print("\nall mutations caught")
