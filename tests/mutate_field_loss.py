#!/usr/bin/env python3
"""Break the alarm field policy on purpose and prove tests/test_alarm_field_loss.py notices.

Each mutation is applied to a temporary copy of both templates. A mutation that survives is
BLIND and the run exits non-zero.

    python3 tests/mutate_field_loss.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALARM_FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json"]
OTHER_FILES = ["Playbooks/SOCRadar-Alarm-Import/azuredeploy.json", "Playbooks/SOCRadar-Audit-Infrastructure/azuredeploy.json"]
FILES = ALARM_FILES + OTHER_FILES
TEST = os.path.join(REPO, "tests", "test_alarm_field_loss.py")


def kql_edit(old, new):
    def mutate(t):
        for r in t["resources"]:
            if r["type"] == "Microsoft.Insights/dataCollectionRules" and "AlarmsDcrName" in r["name"]:
                flow = r["properties"]["dataFlows"][0]
                assert old in flow["transformKql"], old
                flow["transformKql"] = flow["transformKql"].replace(old, new, 1)
    return mutate


def drop_column(name):
    def mutate(t):
        for r in t["resources"]:
            if r["type"].endswith("/tables") and "AlarmsTableName" in r["name"]:
                cols = r["properties"]["schema"]["columns"]
                cols[:] = [c for c in cols if c["name"] != name]
    return mutate


CONTENT = "Content = AlarmPayload['content']"
OLD_TRANSFORM = ("source | extend Content = AlarmPayload['content'] | extend AlarmDetails = AlarmPayload | extend ContentRemovedKeys = parse_json('[]')"
                 " | extend ContentTruncated = (strlen(tostring(Content)) > 64000 or strlen(tostring(AlarmDetails)) > 64000"
                 " or strlen(tostring(AlarmPayload)) > 64000 or strlen(AlarmText) > 64000)")
MUTATIONS = {
    f"Content drops {key}": kql_edit(CONTENT, CONTENT.replace(
        "AlarmPayload['content']", f"bag_remove_keys(AlarmPayload['content'], parse_json('{json.dumps([key])}'))"
    ))
    for key in ("password", "email", "credential_details", "source_full_content", "matched_fragment",
                "secret_match_text", "$.outer.api_key", "$.outer.token")
}
MUTATIONS.update({
    "old duplicated transform restored": kql_edit("source | extend Content = AlarmPayload['content']", OLD_TRANSFORM),
    "DCR rejects dynamic literals": kql_edit("ContentRemovedKeys = parse_json('[]')", "ContentRemovedKeys = dynamic([])"),
    "free-text AlarmText shortened": kql_edit(" | extend ContentTruncated", " | extend AlarmText = substring(AlarmText, 0, 1000) | extend ContentTruncated"),
    "title blanked": kql_edit(" | extend ContentTruncated", " | extend Title = '' | extend ContentTruncated"),
    "new top-level fields dropped": kql_edit("parse_json('[\"alarm_text\",\"content\"]')", "parse_json('[\"alarm_text\",\"content\",\"history\"]')"),
    "raw payload overwritten": kql_edit(" | extend ContentTruncated", " | extend AlarmPayload = parse_json('{}') | extend ContentTruncated"),
    "oversize flag removed": kql_edit("> 64000 or strlen(tostring(AlarmPayload))", "> 640000 or strlen(tostring(AlarmPayload))"),
    "Content column missing": drop_column("Content"),
    "AlarmDetails column missing": drop_column("AlarmDetails"),
})

blind = []
for name, mutate in MUTATIONS.items():
    tmp = tempfile.mkdtemp(prefix="fieldloss-")
    try:
        for rel in FILES:
            dest = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(os.path.join(REPO, rel), encoding="utf-8") as f:
                t = json.load(f)
            if rel in ALARM_FILES:
                mutate(t)
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(t, f)
        env = dict(os.environ, FIELD_LOSS_REPO=tmp, PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run([sys.executable, TEST], env=env, capture_output=True, text=True)
        caught = result.returncode == 1 and "ALARM FIELD LOSS CHECK FAILED" in result.stdout
        if name == "DCR rejects dynamic literals":
            caught = caught and "transformKql must use parse_json instead of dynamic literals" in result.stdout
        print(("caught " if caught else "BLIND  ") + name)
        if not caught:
            blind.append(name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
print(f"{len(MUTATIONS) - len(blind)}/{len(MUTATIONS)} caught")
sys.exit(1 if blind else 0)
