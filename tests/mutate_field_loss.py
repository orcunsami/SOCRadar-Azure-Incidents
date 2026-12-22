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
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json"]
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


MUTATIONS = {
    "e-mail in the Title blanks the Title": kql_edit(" | extend AlarmPayload = pack(", " | extend Title = iff(tostring(AlarmPayload['alarm_text']) matches regex '@', '', Title) | extend AlarmPayload = pack("),
    "free text is searched": kql_edit("| project-away _c", "| where AlarmText !contains 'password' | project-away _c"),
    "new top-level fields dropped (allow-list)": kql_edit("parse_json('[\"content\",\"alarm_id\"", "parse_json('[\"content\",\"history\",\"alarm_id\""),
    "related entities no longer reach AlarmDetails": kql_edit("\"tags\"]')", "\"tags\",\"alarm_related_entities\"]')"),
    "email stays in Content": kql_edit("\"secret_match_text\",\"email\"]')) | extend AlarmDetails", "\"secret_match_text\"]')) | extend AlarmDetails"),
    "password stays in Content": kql_edit("[\"password\",\"credential_details\",\"source_full_content\"", "[\"credential_details\",\"source_full_content\""),
    "nested detector removed": kql_edit("password|passwd|pwd", "zzz|zzz2"),
    "nested detector too broad (secret)": kql_edit("password|passwd|pwd", "password|passwd|pwd|secret"),
    "nested detector matches values": kql_edit("[^\"]*)\"\\s*:'", "[^\"]*)\"'"),
    "removed keys not listed": kql_edit("ContentRemovedKeys = array_concat(_rk, _n)", "ContentRemovedKeys = array_concat(_rk, parse_json('[]'))"),
    "nested names no longer reported": kql_edit("ContentRemovedKeys = array_concat(_rk, _n)", "ContentRemovedKeys = _rk"),
    "top-level secret-like key stays in Content": kql_edit("Content = bag_remove_keys(_cc, _n)", "Content = _cc"),
    "Content blanked through a conditional": kql_edit("Content = bag_remove_keys(_cc, _n)", "Content = iff(array_length(_n) > 0, parse_json('{}'), _cc)"),
    "Content blanked through case": kql_edit("Content = bag_remove_keys(_cc, _n)", "Content = case(array_length(_n) > 0, parse_json('{}'), _cc)"),
    "regex masking introduced": kql_edit("Content = bag_remove_keys(_cc, _n)", "Content = parse_json(replace_regex(tostring(_cc), @'x', @'y'))"),
    "oversize flag removed": kql_edit("> 64000 or strlen(tostring(AlarmDetails))", "> 640000 or strlen(tostring(AlarmDetails))"),
    "Content column missing": drop_column("Content"),
    "AlarmDetails column missing": drop_column("AlarmDetails"),
}

blind = []
for name, mutate in MUTATIONS.items():
    tmp = tempfile.mkdtemp(prefix="fieldloss-")
    try:
        for rel in FILES:
            dest = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(os.path.join(REPO, rel), encoding="utf-8") as f:
                t = json.load(f)
            mutate(t)
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(t, f)
        env = dict(os.environ, FIELD_LOSS_REPO=tmp, PYTHONDONTWRITEBYTECODE="1")
        rc = subprocess.run([sys.executable, TEST], env=env, capture_output=True).returncode
        print(("caught " if rc else "BLIND  ") + name)
        if not rc:
            blind.append(name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
print(f"{len(MUTATIONS) - len(blind)}/{len(MUTATIONS)} caught")
sys.exit(1 if blind else 0)
