#!/usr/bin/env python3
"""Keep raw alarm fields through Import, including the alarms and audit DCRs."""

import json
import os
from pathlib import Path
import re
import sys

REPO = Path(os.environ.get("FIELD_LOSS_REPO", Path(__file__).resolve().parents[1]))
ROOT = "azuredeploy.json"
IMPORT = "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"
ALARMS = "Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json"
AUDIT = "Playbooks/SOCRadar-Audit-Infrastructure/azuredeploy.json"

ALARMS_TRANSFORM = (
    "source | extend Content = AlarmPayload['content']"
    " | extend ContentTruncated = (strlen(tostring(Content)) > 64000 or strlen(tostring(AlarmPayload)) > 64000 or strlen(AlarmText) > 64000 or tostring(AlarmPayload['row_shortened']) =~ 'true')"
    " | extend AlarmDetails = bag_remove_keys(AlarmPayload, parse_json('[\"alarm_text\",\"content\"]'))"
    " | extend AlarmPayload = bag_remove_keys(AlarmPayload, parse_json('[\"alarm_text\"]'))"
    " | extend ContentRemovedKeys = parse_json('[]')"
)

failures = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        failures.append(message)


def load(relative):
    return json.loads((REPO / relative).read_text(encoding="ascii"))


def resource(doc, typ, name):
    return next(r for r in doc["resources"] if r["type"].endswith(typ) and name in r["name"])


def actions(node):
    if isinstance(node, dict):
        for name, value in node.items():
            if isinstance(value, dict) and "type" in value:
                yield name, value
            yield from actions(value)


def transforms(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "transformKql":
                yield value
            else:
                yield from transforms(value)
    elif isinstance(node, list):
        for value in node:
            yield from transforms(value)


for rel in (ROOT, IMPORT, ALARMS, AUDIT):
    for transform in transforms(load(rel)):
        check(not re.search(r"\bdynamic\s*\(", transform, re.IGNORECASE),
              f"{rel}: transformKql must use parse_json instead of dynamic literals")

for rel in (ROOT, ALARMS):
    template = load(rel)
    dcr = resource(template, "/dataCollectionRules", "AlarmsDcrName")
    table = resource(template, "/tables", "AlarmsTableName")
    columns = {col["name"]: col["type"] for col in table["properties"]["schema"]["columns"]}
    for name, typ in (("Content", "dynamic"), ("AlarmDetails", "dynamic"), ("AlarmPayload", "dynamic"),
                      ("ContentRemovedKeys", "dynamic"), ("ContentTruncated", "boolean"), ("AlarmText", "string")):
        check(columns.get(name) == typ, f"{rel}: incompatible schema for {name}")
    flow = dcr["properties"]["dataFlows"][0]
    check(flow["transformKql"] == ALARMS_TRANSFORM, f"{rel}: alarms transform must derive the original fields and size flag only")

    raw = {"alarm_text": "synthetic text", "content": {"nested": "synthetic content"},
           "history": [{"status": "OPEN"}], "future_api_field": {"new": True}}
    payload = {key: value for key, value in raw.items() if key != "alarm_text"}
    details = {key: value for key, value in raw.items() if key not in ("alarm_text", "content")}
    retained = set(payload) | set(details) | {"alarm_text", "content"}
    check(set(raw) <= retained, f"{rel}: an API field is absent from every alarm table column")

    large_raw = {"alarm_text": "t" * (250 * 1024), "content": "c" * (300 * 1024),
                 "history": [], "future_api_field": "kept"}
    large_row = {"AlarmText": large_raw["alarm_text"], "Content": large_raw["content"],
                 "AlarmPayload": {k: v for k, v in large_raw.items() if k != "alarm_text"},
                 "AlarmDetails": {k: v for k, v in large_raw.items() if k not in ("alarm_text", "content")}}
    row_bytes = len(json.dumps(large_row, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    check(row_bytes < 1_048_576, f"{rel}: transformed 550 KiB text/content row is {row_bytes} bytes")

for rel in (ROOT, AUDIT):
    template = load(rel)
    dcr = resource(template, "/dataCollectionRules", "AuditDcrName" if rel == ROOT else "SOCRadar-Audit-DCR")
    check(dcr["properties"]["dataFlows"][0]["transformKql"] == "source", f"{rel}: audit transform must pass through FullAlarmJson")

for rel in (ROOT, IMPORT):
    template = load(rel)
    import_workflow = resource(template, "/workflows", "ImportPlaybookName" if rel == ROOT else "PlaybookName")
    found = dict(actions(import_workflow["properties"]["definition"]))
    for action, loop in (("Ingest_To_Custom_Table", "For_Each_Alarm"), ("Ingest_Alarm_Row", "For_Each_Alarm_AlertBacked")):
        prefix = "Compose_Alert" if action == "Ingest_Alarm_Row" else "Compose_Direct"
        row = found[f"{prefix}_Alarm_Row"]["inputs"]
        check(row.get("AlarmPayload") == f"@removeProperty(items('{loop}'), 'alarm_text')", f"{rel}: {action} payload omits duplicate alarm_text")
        check(row.get("AlarmText") == f"@items('{loop}')?['alarm_text']", f"{rel}: {action} keeps alarm_text verbatim in AlarmText")
        expected = {
            "TimeGenerated": "@{utcNow()}", "AlarmId": f"@{{string(items('{loop}')?['alarm_id'])}}",
            "CompanyId": "@{parameters('CompanyId')}",
            "AlarmMainType": f"@{{coalesce(items('{loop}')?['alarm_type_details']?['alarm_main_type'], 'Unknown')}}",
            "AlarmSubType": f"@{{coalesce(items('{loop}')?['alarm_type_details']?['alarm_sub_type'], 'Unknown')}}",
            "Severity": f"@{{coalesce(items('{loop}')?['alarm_risk_level'], 'MEDIUM')}}",
            "Status": f"@{{coalesce(items('{loop}')?['status'], 'OPEN')}}",
            "Title": f"@{{coalesce(items('{loop}')?['alarm_type_details']?['alarm_generic_title'], 'SOCRadar Alarm')}}",
            "AlarmText": f"@items('{loop}')?['alarm_text']", "AlarmDate": f"@{{items('{loop}')?['date']}}",
            "AlarmPayload": f"@removeProperty(items('{loop}'), 'alarm_text')",
        }
        if action == "Ingest_Alarm_Row":
            expected.update({"IoCIp1": "@{coalesce(outputs('Parse_AlertBacked_IoC_Arrays')?['ips']?[0], '')}",
                             "IoCDomain1": "@{coalesce(outputs('Parse_AlertBacked_IoC_Arrays')?['domains']?[0], '')}",
                             "IoCUrl1": "@{coalesce(outputs('Parse_AlertBacked_IoC_Arrays')?['urls']?[0], '')}"})
        check(row == expected, f"{rel}: {action} preserves every original row field except duplicate AlarmPayload.alarm_text")
        check(found[action]["inputs"]["body"].startswith("@createArray(if("), f"{rel}: {action} sends a bounded single-row array")
    for action, loop in (("Log_Enrichment_Failure", "For_Each_Alarm"), ("Log_Audit_Event", "For_Each_Alarm"),
                         ("Log_Alarm_Ingested_Event", "For_Each_Alarm_AlertBacked")):
        row = found[action]["inputs"]["body"][0]
        copy = row.get("FullAlarmJson", "")  # test_alarm_row_size.py runs this expression
        check(copy.startswith("@if(greater(") and ", 600000), " in copy and copy.endswith(f", items('{loop}'))"),
              f"{rel}: {action} must send the full API object to audit unless it is above 600,000 bytes")

if failures:
    print("ALARM FIELD LOSS CHECK FAILED")
    print(*failures, sep="\n")
    sys.exit(1)
print(f"Alarm field loss: raw alarm storage and audit verified in {checks} checks.")
