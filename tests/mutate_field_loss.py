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
    "alarm_text inside AlarmPayload cut to 1000 characters": kql_edit("'alarm_text', AlarmPayload['alarm_text']", "'alarm_text', substring(tostring(AlarmPayload['alarm_text']), 0, 1000)"),
    "AlarmText cut to 1000 characters": kql_edit("| project-away _c", "| extend AlarmText = substring(AlarmText, 0, 1000) | project-away _c"),
    "new top-level fields dropped (allow-list)": kql_edit("parse_json('[\"content\",\"alarm_id\"", "parse_json('[\"content\",\"history\",\"alarm_id\""),
    "related entities no longer reach AlarmDetails": kql_edit("\"tags\"]')", "\"tags\",\"alarm_related_entities\"]')"),
    "email stays in Content": kql_edit("|secret_match_text|email)", "|secret_match_text)"),
    "matched_fragment stays in Content": kql_edit("|matched_fragment", ""),
    "credential_details stays in Content": kql_edit("|credential_details", ""),
    "password word dropped from the detector": kql_edit("(?:password|passwd", "(?:passwd"),
    "private_key dropped from the detector": kql_edit("|private_key|", "|"),
    "access_key dropped from the detector": kql_edit("|access_key)", ")"),
    "detector is case sensitive": kql_edit("@'(?i)", "@'"),
    "detector removed": kql_edit("password|passwd|pwd", "zzz|zzz2"),
    "detector too broad (secret)": kql_edit("password|passwd|pwd", "password|passwd|pwd|secret"),
    "detector matches values": kql_edit("email)\"\\s*:'", "email)\"'"),
    "nested names listed as removed": kql_edit("iff(isnotnull(_c[tostring(_n[0])])", "iff(isnotnull(_n[0])"),
    "first removed key not listed": kql_edit("pack_array(tostring(_n[0]))", "parse_json('[]')"),
    "top-level secret-like key stays in Content": kql_edit("extend Content = _cc", "extend Content = _c"),
    "Content blanked through a conditional": kql_edit("extend Content = _cc", "extend Content = iff(array_length(_n) > 0, parse_json('{}'), _cc)"),
    "Content blanked through case": kql_edit("extend Content = _cc", "extend Content = case(array_length(_n) > 0, parse_json('{}'), _cc)"),
    "regex masking introduced": kql_edit("extend Content = _cc", "extend Content = parse_json(replace_regex(tostring(_cc), @'x', @'y'))"),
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
