#!/usr/bin/env python3
"""Prove each alarm write failure guard is covered by its test."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")


def load(path):
    return json.loads(path.read_text(encoding="ascii"))


def save(path, doc):
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="ascii")


def workflow(doc):
    resource = next(r for r in doc["resources"] if r["type"].endswith("/workflows") and
                    ("ImportPlaybookName" in r["name"] or "PlaybookName" in r["name"]))
    return resource["properties"]["definition"]["actions"]


def find(node, name):
    if isinstance(node, dict):
        if name in node and isinstance(node[name], dict) and "type" in node[name]:
            return node[name]
        for value in node.values():
            result = find(value, name)
            if result:
                return result
    elif isinstance(node, list):
        for value in node:
            result = find(value, name)
            if result:
                return result
    return None


def prepare(root):
    for relative in TEMPLATES:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / relative, target)
    shutil.copy2(REPO / "README.md", root / "README.md")
    shutil.copytree(REPO / "Analytic Rules", root / "Analytic Rules")


def mutate_flag(root):
    for relative in TEMPLATES:
        path = root / relative
        doc = load(path)
        del find(workflow(doc), "Check_Alarm_Is_New")["actions"]["Flag_Alarm_Write_Failed"]
        save(path, doc)


def mutate_skipped(root):
    for relative in TEMPLATES:
        path = root / relative
        doc = load(path)
        flag = find(workflow(doc), "Flag_Alarm_Write_Failed")
        flag["runAfter"]["Write_Seen_Marker"].remove("Skipped")
        save(path, doc)


def mutate_checkpoint(root):
    for relative in TEMPLATES:
        path = root / relative
        doc = load(path)
        checkpoint = find(workflow(doc), "Write_Checkpoint")
        checkpoint["inputs"]["body"]["LastRunUtc"] = checkpoint["inputs"]["body"]["LastRunUtc"].replace(
            "or(variables('capped'), variables('alarm_write_failed'))", "equals(variables('capped'), true)")
        save(path, doc)


def mutate_terminate(root):
    for relative in TEMPLATES:
        path = root / relative
        doc = load(path)
        del find(workflow(doc), "Fail_Alarm_Write_Failed")["actions"]["Terminate_Alarm_Write_Failed"]
        save(path, doc)


MUTATIONS = (
    ("remove flag action", mutate_flag),
    ("remove Skipped", mutate_skipped),
    ("advance checkpoint on write failure", mutate_checkpoint),
    ("remove failure Terminate", mutate_terminate),
)

with tempfile.TemporaryDirectory(prefix="alarm-write-mut-") as temporary:
    base = Path(temporary)
    for name, mutation in MUTATIONS:
        root = base / name.replace(" ", "_")
        root.mkdir()
        prepare(root)
        mutation(root)
        result = subprocess.run([sys.executable, str(REPO / "tests/test_alarm_write_failure.py")],
                                env={**__import__("os").environ, "ALARM_WRITE_REPO": str(root)},
                                text=True, capture_output=True)
        if result.returncode == 0:
            print(f"MUTATION SURVIVED: {name}")
            sys.exit(1)
        print(f"caught: {name}")

print(f"Alarm write failure mutations: {len(MUTATIONS)}/{len(MUTATIONS)} caught.")
