#!/usr/bin/env python3
"""Break the once-a-day rescan on purpose and prove tests/test_daily_rescan.py notices.

Each mutation is applied to both hand-maintained copies (azuredeploy.json and the standalone
playbook), so the drift check stays quiet and only the rescan test can catch it. A mutation
that survives is BLIND and the run exits non-zero.

    python3 tests/mutate_daily_rescan.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["azuredeploy.json", os.path.join("Playbooks", "SOCRadar-Alarm-Import", "azuredeploy.json")]
TEST = os.path.join("tests", "test_daily_rescan.py")


def find(actions, name):
    for key, value in actions.items():
        if key == name:
            return value
        for sub in ("actions", "else"):
            if sub in value:
                inner = value[sub] if sub == "actions" else value[sub].get("actions", {})
                hit = find(inner, name)
                if hit is not None:
                    return hit
    return None


def import_actions(template):
    for resource in template["resources"]:
        if resource["type"] == "Microsoft.Logic/workflows":
            actions = resource["properties"]["definition"]["actions"]
            if "Determine_Lookback" in actions:
                return actions


def lookback(old, new):
    def edit(t):
        node = find(import_actions(t), "Determine_Lookback")
        assert old in node["inputs"], old
        node["inputs"] = node["inputs"].replace(old, new, 1)
    return edit


def lookback_all(old, new):
    def edit(t):
        node = find(import_actions(t), "Determine_Lookback")
        assert old in node["inputs"], old
        node["inputs"] = node["inputs"].replace(old, new)
    return edit


def drop_user_agent(t):
    del find(import_actions(t), "Get_SOCRadar_Page")["inputs"]["headers"]["User-Agent"]


def initial_window(old, new):
    def edit(template):
        workflow = next(resource for resource in template["resources"]
                        if "Determine_Lookback" in resource.get("properties", {}).get("definition", {}).get("actions", {}))
        parameter = workflow["properties"]["parameters"]["InitialLookbackMinutes"]
        assert old in parameter["value"], old
        parameter["value"] = parameter["value"].replace(old, new, 1)
    return edit


def drop_backfill_user_agent(t):
    del find(import_actions(t), "Fetch_Backfill_Alarm")["inputs"]["headers"]["User-Agent"]


def rescan_parameter(t):
    t["parameters"]["RescanDays"] = {"type": "int", "defaultValue": 5}


def drop_truncated_gate(t):
    gate = find(import_actions(t), "Check_If_Should_Import")["expression"]["and"]
    gate[:] = [g for g in gate if "incidents_truncated" not in json.dumps(g)]


def suppress_capped_daily(t):
    actions = import_actions(t)
    expression = actions["Determine_Lookback"]["inputs"]
    start = expression.index("if(equals(toLower(string(coalesce(body('Read_Checkpoint')?['Capped']")
    end = expression.index(", min(max(", start)
    branch = expression[start:end]
    assert branch.endswith(", 7200, 0))")
    branch = branch[:-len(", 7200, 0))")] + ", 0, 0))"
    actions["Determine_Lookback"]["inputs"] = expression[:start] + branch + expression[end:]


MUTATIONS = [
    ("the once-a-day guard removed (rescan on every run)",
     lookback("less(ticks(if(empty(body('Read_Checkpoint')?['LastRunUtc']), utcNow(), body('Read_Checkpoint')?['LastRunUtc'])), ticks(concat(",
             "greater(ticks(if(empty(body('Read_Checkpoint')?['LastRunUtc']), utcNow(), body('Read_Checkpoint')?['LastRunUtc'])), ticks(concat(")),
    ("the guard uses a stale fallback for an empty checkpoint",
     lookback_all("if(empty(body('Read_Checkpoint')?['LastRunUtc']), utcNow(), body('Read_Checkpoint')?['LastRunUtc'])",
                 "if(empty(body('Read_Checkpoint')?['LastRunUtc']), '2026-01-01T00:00:00Z', body('Read_Checkpoint')?['LastRunUtc'])")),
    ("the rescan window cut to 12 hours", lookback("7200", "720")),
    ("the rescan hour moved to 19:00", lookback("'T09:00:00Z'", "'T19:00:00Z'")),
    ("a capped run suppresses the daily expansion", suppress_capped_daily),
    ("the rescan before 09:00 instead of after",
     lookback("greaterOrEquals(ticks(utcNow()), ticks(concat(formatDateTime(utcNow(), 'yyyy-MM-dd'), 'T09:00:00Z')))"
              , "less(ticks(utcNow()), ticks(concat(formatDateTime(utcNow(), 'yyyy-MM-dd'), 'T09:00:00Z')))")),
    ("the 7-day clamp removed", lookback("10080", "100800")),
    ("the first daily window loses its margin", initial_window("1515", "1440")),
    ("the first daily window is applied in Off", initial_window("'Off'", "'8'")),
    ("Keep loses the daily lookback for a retained schedule",
     initial_window("empty(reference(variables('ImportScheduleReaderName')).outputs.recurrence.value)", "true()")),
    ("Keep applies the daily lookback on a first install",
     initial_window("empty(reference(variables('ImportScheduleReaderName')).outputs.recurrence.value)", "equals(parameters('ImportDailyHour'), 'Off')")),
    ("the User-Agent dropped from the page call", drop_user_agent),
    ("the User-Agent dropped from the backfill call", drop_backfill_user_agent),
    ("a parameter that exposes the rescan", rescan_parameter),
    ("Direct mode imports while the existing-incident list is cut short", drop_truncated_gate),
]


def run(workdir):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, TEST], cwd=workdir, env=env, capture_output=True, text=True)
    # exit 1 alone also means a traceback; only the test's own failure banner counts as caught
    return 1 if done.returncode == 1 and "DAILY RESCAN CHECK FAILED" in done.stdout else (2 if done.returncode else 0)


blind = []
for label, edit in MUTATIONS:
    work = tempfile.mkdtemp(prefix="mutate-rescan-")
    try:
        os.makedirs(os.path.join(work, "tests"))
        shutil.copy(os.path.join(REPO, TEST), os.path.join(work, TEST))
        helper = os.path.join("tests", "test_import_daily_hour.py")
        shutil.copy(os.path.join(REPO, helper), os.path.join(work, helper))
        for rel in FILES:
            dest = os.path.join(work, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
                template = json.load(fh)
            edit(template)
            with open(dest, "w", encoding="utf-8") as fh:
                json.dump(template, fh, indent=4)
        code = run(work)
        verdict = "caught" if code == 1 else ("CRASH" if code else "BLIND")
        print(f"  {verdict:7} {label}")
        if verdict != "caught":
            blind.append(label)
    finally:
        shutil.rmtree(work, ignore_errors=True)

if blind:
    print(f"\n{len(blind)} mutation(s) blind or crashed.")
    sys.exit(1)
print(f"\nall {len(MUTATIONS)} mutation(s) caught, blind 0")
