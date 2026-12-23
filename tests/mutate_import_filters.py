#!/usr/bin/env python3
"""Break the import filters one way at a time in a temp copy; tests/test_import_filters.py must fail each time.

Run:  python3 tests/mutate_import_filters.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]
PAIRS = [
    ("All stops overriding On hold", "[or(parameters('ImportAllStatuses'), parameters('ImportOnHold'))]", "[parameters('ImportOnHold')]"),
    ("status parameter renamed", "&status=", "&statuses="),
    ("ON_HOLD group loses a status", "VENDOR_ASSESSMENT", "VENDOR_X"),
    ("CLOSED group loses a status", "NOT_APPLICABLE", "NOT_APPLICABL"),
    ("rejected page is still counted as read", '"@length(body(\'Filter_Unexpected_Alarms\'))"', '"@length(createArray())"'),
    ("rejected page is still imported", '"@body(\'Filter_Allowed_Alarms\')"', '"@coalesce(body(\'Parse_Page_Response\')?[\'data\']?[\'alarms\'], json(\'[]\'))"'),
    ("filter sent to the backfill-free query again as queries", "&include_total_records=true@{parameters('ImportStatusQuery')}", "&include_total_records=true"),
    ("gate ignores the allowed list", "contains(parameters('ImportAllowedStatuses')", "contains(createArray('OPEN')"),
    ("status compared case-sensitively", "toUpper(coalesce(item()?['status'], ''))", "coalesce(item()?['status'], '')"),
    ("an unknown status makes the page unexpected", "contains(createArray('OPEN', 'INVESTIGATING', 'PENDING_INFO', 'LEGAL_REVIEW', 'VENDOR_ASSESSMENT', 'RESOLVED', 'FALSE_POSITIVE', 'DUPLICATE', 'PROCESSED_INTERNALLY', 'MITIGATED', 'NOT_APPLICABLE'), toUpper(coalesce(item()?['status'], ''))), ", ""),
    ("an unrecognised alarm leaves no audit mark", "not recognised", "recognised"),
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

# Remove each value from each known-value list independently, in each template.
known_mutations = 0
with tempfile.TemporaryDirectory(prefix="mutf-known-") as root:
    for rel in FILES:
        dst = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(REPO, rel), dst)
    for rel in FILES:
        dst = os.path.join(root, rel)
        original = open(dst, encoding="utf-8").read()
        for match in re.finditer(r"createArray\(([^()]*)\)", original):
            values = re.findall(r"'([^']+)'", match.group(1))
            if not values or values[0] not in ("OPEN", "CRITICAL", "INVESTIGATING"):
                continue
            for index, value in enumerate(values):
                remaining = values[:index] + values[index + 1:]
                replacement = "createArray(" + ", ".join(repr(v) for v in remaining) + ")"
                mutated = original[:match.start()] + replacement + original[match.end():]
                with open(dst, "w", encoding="utf-8") as handle:
                    handle.write(mutated)
                known_mutations += 1
                if not run(root):
                    missed.append(f"{rel}:{match.start()}: removed {value}")
        # The ARM-generated allowed lists contain the same values in selectable groups.
        template = json.loads(original)
        for name in ("importAllowedStatuses",):
            expression = template["variables"][name]
            for match in re.finditer(r"json\('([^']+)'\)", expression):
                values = json.loads(match.group(1))
                for index, value in enumerate(values):
                    remaining = values[:index] + values[index + 1:]
                    replacement = "json('" + json.dumps(remaining) + "')"
                    changed = expression[:match.start()] + replacement + expression[match.end():]
                    template["variables"][name] = changed
                    with open(dst, "w", encoding="utf-8") as handle:
                        json.dump(template, handle)
                    known_mutations += 1
                    if not run(root):
                        missed.append(f"{rel}:{name}: removed {value}")
                    template["variables"][name] = expression
        with open(dst, "w", encoding="utf-8") as handle:
            handle.write(original)
print(f"Known-value list deletions tested: {known_mutations}")
if known_mutations != 182:
    missed.append(f"Expected 182 known-value mutations, got {known_mutations}")

FORM = os.path.join(REPO, "createUiDefinition.json")
OPEN_TERM = "not(coalesce(steps('incidentSync').ImportOpen, bool('true')))"
HOLD_TERM = "not(steps('incidentSync').ImportOnHold)"
ALL_REFERENCE = "steps('incidentSync').ImportAllStatuses"
ALL_TERM = f"coalesce({ALL_REFERENCE}, bool('true'))"
FORM_MUTATIONS = [
    ("form: bare and operator in a visible expression", f"{OPEN_TERM}, {HOLD_TERM}", f"{OPEN_TERM} and {HOLD_TERM}"),
    ("form: garbled visible expression", f"[and({OPEN_TERM}", f"[@@and({OPEN_TERM}"),
    ("form: unset Open fails to use its default", OPEN_TERM, OPEN_TERM.replace("'true'", "'false'")),
    ("form: blocker watches the wrong checkbox", f"not({ALL_TERM}))]", "not(steps('incidentSync').ImportClosed))]"),
    ("form: blocker always visible", f'"visible": "[and({OPEN_TERM}', f'"visible": "[or(true(), {OPEN_TERM}'),
    ("form: unset All exposes individual checkboxes", f'"visible": "[not({ALL_TERM})]"', f'"visible": "[not({ALL_REFERENCE})]"'),
    ("form: unset All fails to suppress individual outputs", f'"ImportOpen": "[if({ALL_TERM},', f'"ImportOpen": "[if({ALL_REFERENCE},'),
    ("form: All output loses its default", f'"ImportAllStatuses": "[{ALL_TERM}]"', f'"ImportAllStatuses": "[{ALL_REFERENCE}]"'),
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

RULE_MUTATIONS = [
    (
        "All no longer opens incidents for On hold",
        "if(or(parameters('ImportOnHold'), parameters('ImportAllStatuses')),",
        "if(parameters('ImportOnHold'),",
    ),
    (
        "the widened rule opens incidents for a closed alarm",
        r'\"VENDOR_ASSESSMENT\")',
        r'\"VENDOR_ASSESSMENT\", \"RESOLVED\")',
    ),
]
with tempfile.TemporaryDirectory(prefix="mutf-onhold-") as root:
    for rel in FILES:
        dst = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(REPO, rel), dst)
    for rel in FILES:
        dst = os.path.join(root, rel)
        with open(dst, encoding="ascii") as handle:
            original = handle.read()
        for label, old, new in RULE_MUTATIONS:
            case = f"{rel}: {label}"
            if old not in original:
                missed.append(f"{case}: pattern not found")
                continue
            with open(dst, "w", encoding="ascii") as handle:
                handle.write(original.replace(old, new, 1))
            result = subprocess.run(
                [sys.executable, os.path.join(REPO, "tests/test_onhold_rules.py")],
                env=dict(os.environ, FILTERS_REPO=root),
                capture_output=True,
                text=True,
            )
            caught = result.returncode == 1 and "ON HOLD RULES CHECK FAILED" in result.stdout
            print(("caught " if caught else "MISSED ") + case)
            if not caught:
                missed.append(case)
        with open(dst, "w", encoding="ascii") as handle:
            handle.write(original)

if missed:
    print("\nNOT CAUGHT:", *missed, sep="\n  ")
    sys.exit(1)
print("\nall mutations caught")
