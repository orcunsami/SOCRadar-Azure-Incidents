#!/usr/bin/env python3
"""Bound DCR alarm row size without dropping alarm text or rule inputs."""
import json
import os
from pathlib import Path
import sys

REPO = Path(os.environ.get("ALARM_SIZE_REPO", Path(__file__).resolve().parents[1]))
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
LOOPS = {"Ingest_To_Custom_Table": "For_Each_Alarm", "Ingest_Alarm_Row": "For_Each_Alarm_AlertBacked"}
RULE_FIELDS = ("alarm_asset", "tags", "phishing_domain", "ip_address", "score", "phishing_keyword",
               "compromised_domains", "compromised_ips", "malware_family", "malware_path", "content")
failures = []
checks = 0

def check(ok, msg):
    global checks
    checks += 1
    if not ok: failures.append(msg)

def actions(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, dict) and "type" in v: yield k, v
            yield from actions(v)
    elif isinstance(node, list):
        for v in node: yield from actions(v)

def workflow(path):
    doc = json.loads((REPO / path).read_text(encoding="ascii"))
    res = next(r for r in doc["resources"] if r["type"].endswith("/workflows") and ("ImportPlaybookName" in r["name"] or "PlaybookName" in r["name"]))
    return dict(actions(res["properties"]["definition"]))

def byte_len(obj): return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

def bounded(alarm, loop, extra=()):
    row = {"TimeGenerated":"2026-01-01T00:00:00Z", "AlarmId":str(alarm.get("alarm_id", "")), "CompanyId":"132",
           "AlarmMainType":alarm.get("alarm_type_details",{}).get("alarm_main_type", "Unknown"),
           "AlarmSubType":alarm.get("alarm_type_details",{}).get("alarm_sub_type", "Unknown"),
           "Severity":alarm.get("alarm_risk_level", "MEDIUM"), "Status":alarm.get("status", "OPEN"),
           "Title":alarm.get("alarm_type_details",{}).get("alarm_generic_title", "SOCRadar Alarm"),
           "AlarmText":alarm.get("alarm_text", ""), "AlarmDate":alarm.get("date", ""),
           "AlarmPayload":{k:v for k,v in alarm.items() if k != "alarm_text"}}
    row.update(extra)
    if byte_len(row) <= 1_000_000: return row, 0
    text = row["AlarmText"][:250_000]
    content = str(alarm.get("content", ""))[:250_000]
    stage1 = dict(row, AlarmText=text, AlarmPayload=dict(row["AlarmPayload"], content=content))
    if byte_len(stage1) <= 1_000_000: return stage1, 1
    original_payload = json.dumps({k:v for k,v in alarm.items() if k != "alarm_text"}, ensure_ascii=False, separators=(",", ":"))
    payload65 = {key:str(alarm.get(key, ""))[:1000] for key in RULE_FIELDS if key != "content"}
    payload65.update(content=str(alarm.get("content", ""))[:65_000], truncated_payload=original_payload[:65_000])
    stage65 = dict(row, AlarmText=row["AlarmText"][:65_000], AlarmPayload=payload65)
    if byte_len(stage65) <= 1_000_000: return stage65, 2
    safe = dict(payload65, content=str(alarm.get("content", ""))[:30_000], truncated_payload=original_payload[:30_000])
    final = dict(row, AlarmText=row["AlarmText"][:65_000], AlarmPayload=safe)
    return final, 3

for path in TEMPLATES:
    found = workflow(path)
    for action, loop in LOOPS.items():
        post = found[action]
        prefix = "Compose_Alert" if action == "Ingest_Alarm_Row" else "Compose_Direct"
        full_name, mid_name, final_name = f"{prefix}_Alarm_Row", f"{prefix}_Alarm_Row_250k", f"{prefix}_Alarm_Row_30k"
        row_expr = post.get("inputs",{}).get("body")
        tier65_name = f"{prefix}_Alarm_Row_65k"
        size = lambda name: f"div(mul(length(base64(string(outputs('{name}')))),3),4)"
        expected = f"@createArray(if(greater({size(full_name)},1000000),if(greater({size(mid_name)},1000000),if(greater({size(tier65_name)},1000000),outputs('{final_name}'),outputs('{tier65_name}')),outputs('{mid_name}')),outputs('{full_name}')))"
        check(row_expr == expected, f"{path}: {action} selects row by measured UTF-8 bytes")
        full = found.get(full_name,{}).get("inputs",{})
        mid = found.get(mid_name,{}).get("inputs",{})
        tier65 = found.get(tier65_name,{}).get("inputs",{})
        final = found.get(final_name,{}).get("inputs",{})
        check(full.get("AlarmText") == f"@items('{loop}')?['alarm_text']", f"{path}: full AlarmText is unchanged")
        check(full.get("AlarmPayload") == f"@removeProperty(items('{loop}'), 'alarm_text')", f"{path}: payload omits duplicate alarm_text")
        check(mid.get("AlarmText", "").startswith(f"@if(greater(length(string(items('{loop}')?['alarm_text'])),250000),substring(string(items('{loop}')?['alarm_text']),0,250000),items('{loop}')?['alarm_text'])"), f"{path}: first fallback caps AlarmText without short-string failure")
        check(mid.get("AlarmPayload","").find("250000") >= 0, f"{path}: first fallback caps content")
        check(tier65.get("AlarmText", "").startswith(f"@if(greater(length(string(items('{loop}')?['alarm_text'])),65000),substring(string(items('{loop}')?['alarm_text']),0,65000),items('{loop}')?['alarm_text'])"), f"{path}: second fallback caps AlarmText at 65k")
        check("content" in tier65.get("AlarmPayload", "") and "65000" in tier65.get("AlarmPayload", ""), f"{path}: second fallback caps content and payload prefix at 65k")
        check(final.get("AlarmText", "").startswith(f"@if(greater(length(string(items('{loop}')?['alarm_text'])),65000),substring(string(items('{loop}')?['alarm_text']),0,65000),items('{loop}')?['alarm_text'])"), f"{path}: emergency row keeps text above the DCR flag threshold")
        final_payload = final.get("AlarmPayload", "")
        check("truncated_payload" in final_payload and "30000" in final_payload, f"{path}: emergency payload is byte-bounded")
        check("if(greater(length(" in mid.get("AlarmPayload", "") and "if(greater(length(" in tier65.get("AlarmPayload", "") and "if(greater(length(" in final_payload, f"{path}: payload string cuts are guarded for short values")
        check(all(field in final_payload for field in RULE_FIELDS), f"{path}: emergency payload retains analytic rule inputs")
        check(all(a in found for a in (full_name, mid_name, tier65_name, final_name)), f"{path}: all row tiers exist")
        check(found.get(mid_name,{}).get("runAfter") == {full_name:["Succeeded"]}
              and found.get(tier65_name,{}).get("runAfter") == {mid_name:["Succeeded"]}
              and found.get(final_name,{}).get("runAfter") == {tier65_name:["Succeeded"]},
              f"{path}: each fallback waits for the previous row tier")
        check(post.get("runAfter") == {final_name:["Succeeded"]}, f"{path}: POST waits for the final size-tier Compose")

# Contract examples include independently oversized fields and adversarial text encodings.
base = {"alarm_id":7,"alarm_type_details":{"alarm_main_type":"Other","alarm_sub_type":"X","alarm_generic_title":"T"},
        "alarm_risk_level":"HIGH","status":"OPEN","date":"2026-01-01","alarm_asset":"asset","tags":["x"]}
cases = [("small",dict(base,alarm_text="ok",content={"x":1})),
         ("text",dict(base,alarm_text="T"*1_100_000,content={"x":1})),
         ("content",dict(base,alarm_text="ok",content="C"*1_100_000)),
         ("both",dict(base,alarm_text="T"*700_000,content="C"*700_000)),
         ("other",dict(base,alarm_text="ok",content="x",history="H"*1_100_000)),
         ("unicode",dict(base,alarm_text=("\u0130\U0001f600\n\x00\\\""*100_000),content=("\U0001f600\x01"*400_000)))]
for name, alarm in cases:
    row, tier = bounded(alarm, "For_Each_Alarm_AlertBacked")
    check(byte_len(row) <= 1_000_000, f"model {name}: row is at most 1,000,000 bytes")
    check(("alarm_text" not in row["AlarmPayload"]), f"model {name}: payload has no duplicate alarm_text")
    if name == "small":
        check(tier == 0 and row["AlarmText"] == alarm["alarm_text"] and row["AlarmPayload"] == {k:v for k,v in alarm.items() if k != "alarm_text"}, "small row preserves fields except duplicate payload alarm_text")
    elif name in ("text", "content", "both", "other", "unicode"):
        check(tier in (1,2,3), f"model {name}: oversized row enters fallback")
        threshold = max(len(row["AlarmText"]), len(str(row["AlarmPayload"])), len(str(row["AlarmPayload"].get("content", "")))) > 64_000
        check(threshold, f"model {name}: DCR ContentTruncated threshold remains crossed")

if failures:
    print("ALARM ROW SIZE CHECK FAILED"); print(*failures, sep="\n"); sys.exit(1)
print(f"Alarm row size: {checks} checks passed.")
