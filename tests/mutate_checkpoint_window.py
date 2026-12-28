#!/usr/bin/env python3
"""Prove the checkpoint-window test catches the four reported regressions."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
TEST = "tests/test_checkpoint_window.py"
LAST = "body('Read_Checkpoint')?['LastRunUtc']"
CAP = "body('Read_Checkpoint')?['Capped']"


def import_actions(template):
    return next(r["properties"]["definition"]["actions"] for r in template["resources"]
                if r.get("type") == "Microsoft.Logic/workflows"
                and "Determine_Lookback" in r["properties"]["definition"]["actions"])


def find_write(actions):
    if "Write_Checkpoint" in actions:
        return actions["Write_Checkpoint"]["inputs"]["body"]
    for value in actions.values():
        if isinstance(value, dict):
            for key in ("actions", "else", "default"):
                child = value.get(key)
                if isinstance(child, dict):
                    result = find_write(child.get("actions", child))
                    if result is not None:
                        return result
    return None


def change_daily(template):
    actions = import_actions(template)
    expression = actions["Determine_Lookback"]["inputs"]
    start = expression.index(f"if(equals(toLower(string(coalesce({CAP}, 'false')))")
    end = expression.index(", min(max(", start)
    branch = expression[start:end]
    assert branch.endswith(", 7200, 0))")
    branch = branch[:-len(", 7200, 0))")] + ", 0, 0))"
    actions["Determine_Lookback"]["inputs"] = expression[:start] + branch + expression[end:]



def restore_coalesce(template):
    body = find_write(import_actions(template))
    body["LastRunUtc"] = "@{if(equals(variables('capped'), true), coalesce(" + LAST + ", addMinutes(outputs('Capture_Run_Start'), mul(-1, outputs('Determine_Lookback')))), outputs('Capture_Run_Start'))}"



def restore_clamp(template):
    actions = import_actions(template)
    expr = actions["Determine_Lookback"]["inputs"]
    start = expr.index(f"if(equals(toLower(string(coalesce({CAP}, 'false')))")
    end = expr.index(", min(max(", start)
    branch = expr[start:end]
    result_start = branch.index(", max(") + 2
    branch = branch[:result_start] + "min(" + branch[result_start:] + ", 10080)"
    actions["Determine_Lookback"]["inputs"] = expr[:start] + branch + expr[end:]



def run_start(template):
    body = find_write(import_actions(template))
    body["LastRunUtc"] = "@{outputs('Capture_Run_Start')}"


MUTATIONS = (
    ("daily expansion suppressed while capped", change_daily),
    ("coalesce keeps the old blank checkpoint", restore_coalesce),
    ("10080 clamp applies during capped buildup", restore_clamp),
    ("capped write stores run start instead of window start", run_start),
)


def run(workdir):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, TEST], cwd=workdir, env=env,
                            capture_output=True, text=True)
    if result.returncode and "CHECKPOINT WINDOW FAILED" not in result.stdout:
        print(result.stdout[-1000:]); print(result.stderr[-1000:])
    return 1 if result.returncode == 1 and "CHECKPOINT WINDOW FAILED" in result.stdout else (2 if result.returncode else 0)


blind = []
for label, mutate in MUTATIONS:
    work = tempfile.mkdtemp(prefix="mutate-checkpoint-window-")
    try:
        os.makedirs(os.path.join(work, "tests"))
        shutil.copy(os.path.join(REPO, TEST), os.path.join(work, TEST))
        for path in FILES:
            with open(os.path.join(REPO, path), encoding="utf-8") as source:
                template = json.load(source)
            mutate(template)
            destination = os.path.join(work, path)
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with open(destination, "w", encoding="utf-8") as output:
                json.dump(template, output, indent=4)
        status = run(work)
        verdict = "caught" if status == 1 else ("CRASH" if status else "BLIND")
        print(f"  {verdict:7} {label}")
        if verdict != "caught":
            blind.append(label)
    finally:
        shutil.rmtree(work, ignore_errors=True)

if blind:
    print(f"\n{len(blind)} mutation(s) blind or crashed")
    sys.exit(1)
print(f"\nall {len(MUTATIONS)} checkpoint-window mutations caught, blind 0")
