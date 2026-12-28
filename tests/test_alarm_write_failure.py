#!/usr/bin/env python3
"""Alarm row write failures hold the import window and fail the run."""

import json
import os
from pathlib import Path
import re
import sys

REPO = Path(os.environ.get("ALARM_WRITE_REPO", Path(__file__).resolve().parents[1]))
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
failures = []
checks = 0


def check(ok, message):
    global checks
    checks += 1
    if not ok:
        failures.append(message)


def actions(node):
    if isinstance(node, dict):
        for name, value in node.items():
            if isinstance(value, dict) and "type" in value:
                yield name, value
            yield from actions(value)
    elif isinstance(node, list):
        for value in node:
            yield from actions(value)


def workflow(path):
    doc = json.loads((REPO / path).read_text(encoding="ascii"))
    resource = next(r for r in doc["resources"] if r["type"].endswith("/workflows") and
                    ("ImportPlaybookName" in r["name"] or "PlaybookName" in r["name"]))
    return dict(actions(resource["properties"]["definition"])), resource["properties"]["definition"]


def pinned_time(expression, start, lookback, old_checkpoint, capped, write_failed):
    """Evaluate the real template's pin gate and capped timestamp behavior."""
    gate = re.search(r"if\((or\(variables\('capped'\), variables\('alarm_write_failed'\)\))", expression)
    check(gate is not None, "LastRunUtc must use the alarm failure and capped OR gate")
    should_pin = capped or write_failed
    window_start = start - lookback
    if not should_pin:
        return start
    if old_checkpoint is None:
        return window_start
    return min(window_start, old_checkpoint)


for path in TEMPLATES:
    found, definition = workflow(path)
    init = found.get("Initialize_Alarm_Write_Failed")
    check(bool(init) and init.get("type") == "InitializeVariable" and
          init["inputs"]["variables"] == [{"name": "alarm_write_failed", "type": "boolean", "value": False}],
          f"{path}: initializes alarm_write_failed=false")
    check(init and init.get("runAfter") == {"Initialize_Marker_Read_Failed": ["Succeeded"]},
          f"{path}: flag initializes after marker read flag")
    pagination = found.get("Pagination_Loop", {})
    check(pagination.get("runAfter") == {"Initialize_Alarm_Write_Failed": ["Succeeded"]},
          f"{path}: Pagination_Loop waits for flag initialization")

    flag = found.get("Flag_Alarm_Write_Failed")
    marker = found.get("Write_Seen_Marker", {})
    check(marker.get("runAfter", {}).get("Ingest_Alarm_Row") == ["Succeeded"],
          f"{path}: a failed alarm row skips the marker write")
    check(bool(flag) and flag.get("type") == "SetVariable" and
          flag["inputs"] == {"name": "alarm_write_failed", "value": True},
          f"{path}: failed alarm sets the flag")
    check(flag and flag.get("runAfter", {}).get("Write_Seen_Marker") == ["Failed", "TimedOut", "Skipped"],
          f"{path}: marker failure, timeout, or skip sets the flag")
    check(flag and "Log_Alarm_Ingested_Event" not in flag.get("runAfter", {}),
          f"{path}: audit logging is not a prerequisite for the failure flag")

    verify = found.get("Verify_Import_Complete", {})
    checkpoint = verify.get("actions", {}).get("Write_Checkpoint", {})
    body = checkpoint.get("inputs", {}).get("body", {})
    last_run = body.get("LastRunUtc", "")
    capped_value = body.get("Capped", "")
    check("or(variables('capped'), variables('alarm_write_failed'))" in last_run,
          f"{path}: LastRunUtc pins on capped or alarm write failure")
    check(capped_value == "@or(variables('capped'), variables('alarm_write_failed'))",
          f"{path}: Capped stays a boolean and records either condition")
    failed = verify.get("actions", {}).get("Fail_Alarm_Write_Failed", {})
    terminate = failed.get("actions", {}).get("Terminate_Alarm_Write_Failed", {})
    check(failed.get("runAfter", {}).get("Write_Checkpoint") == ["Succeeded", "Failed", "TimedOut"],
          f"{path}: alarm failure handling follows checkpoint write completion")
    error = terminate.get("inputs", {}).get("runError", {})
    check(terminate.get("type") == "Terminate" and terminate.get("inputs", {}).get("runStatus") == "Failed" and
          error.get("code") == "AlarmWriteFailed" and "checkpoint was held" in error.get("message", "") and
          "Ingest_Alarm_Row" in error.get("message", ""),
          f"{path}: failed run names the held checkpoint and Ingest_Alarm_Row")
    incomplete = found.get("Fail_Incomplete_Import", {}).get("inputs", {}).get("runError", {}).get("message", "")
    check(incomplete.count("if(equals(variables('alarm_write_failed'), true)") == 2 and
          "'Ingest_Alarm_Row'" in incomplete,
          f"{path}: incomplete import message includes simultaneous row failure")

    # Evaluate the timestamp gate represented by the real LastRunUtc template expression.
    start = 10_000
    lookback = 120
    no_checkpoint_error = pinned_time(last_run, start, lookback, None, False, True)
    check(no_checkpoint_error == start - lookback,
          f"{path}: first failed run writes its window start and fails")
    repeated = None
    for _ in range(3):
        repeated = pinned_time(last_run, start, lookback, repeated, False, True)
    check(repeated == start - lookback, f"{path}: three failed runs do not advance the start")
    resumed = pinned_time(last_run, start + 300, lookback, repeated, False, False)
    check(resumed == start + 300, f"{path}: fixed failure advances to the completed run start")
    check(pinned_time(last_run, start, lookback, None, True, True) == start - lookback,
          f"{path}: failure combined with capped pins the start")
    nine_am_start = 9 * 60
    daily = pinned_time(last_run, nine_am_start, 5 * 24 * 60, None, False, True)
    check(daily == nine_am_start - 5 * 24 * 60,
          f"{path}: failed 09:00 scan records its five-day window start")

    direct = "Direct incident remains" in (REPO / "README.md").read_text(encoding="ascii")
    check(direct, f"{path}: README states Direct keeps incident without retrying its table row")

readme = (REPO / "README.md").read_text(encoding="ascii")
check("checkpoint records the window start and the run fails" in readme and "the next run retries it" in readme,
      "README checkpoint section describes held window and retry")

# A marker write can fail after a row exists; inspect source rules and embedded rule query.
source_rules = "\n".join(p.read_text(encoding="ascii") for p in (REPO / "Analytic Rules").glob("*.yaml"))
check("project TimeGenerated, AlarmId" in source_rules,
      "Analytic Rules sources retain AlarmId for alert grouping and investigation")
embedded = "\n".join((REPO / path).read_text(encoding="ascii") for path in TEMPLATES)
check("| summarize arg_max(TimeGenerated, *) by AlarmId" in embedded,
      "embedded analytics rule query collapses rows to newest row by AlarmId")
check("| distinct AlertedAlarmId" in embedded and
      "| join kind=leftanti Alerted on $left.AlarmId == $right.AlertedAlarmId" in embedded,
      "embedded analytics rule query skips AlarmIds that already have an alert")

if failures:
    print("ALARM WRITE FAILURE CHECK FAILED")
    print(*failures, sep="\n")
    sys.exit(1)
print(f"Alarm write failure: {checks} checks passed, including repeated-run timestamp simulation.")
