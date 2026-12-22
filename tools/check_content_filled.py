#!/usr/bin/env python3
"""Read-only check after a deployment: is SOCRadar_Alarms_CL.Content filled?

Exit 0 when at least one new row has Content, 1 when rows exist but none has Content
(the 22 Dec 2026 failure: a conditional assignment returned null in the live DCR),
2 when there are no rows to judge yet. Nothing is written; only a query is run.

    python3 tools/check_content_filled.py -g <resource-group> -w <workspace-name> [--hours 24]
"""
import argparse
import json
import subprocess
import sys

ap = argparse.ArgumentParser()
ap.add_argument("-g", "--resource-group", required=True)
ap.add_argument("-w", "--workspace", required=True)
ap.add_argument("--hours", type=int, default=24)
a = ap.parse_args()

def az(*args):
    r = subprocess.run(["az", *args], capture_output=True, text=True)
    if r.returncode:
        sys.exit("az failed: " + r.stderr.strip()[:300])
    return r.stdout.strip()

wid = az("monitor", "log-analytics", "workspace", "show", "-g", a.resource_group, "-n", a.workspace, "--query", "customerId", "-o", "tsv")
kql = (f"SOCRadar_Alarms_CL | where TimeGenerated > ago({a.hours}h) | summarize Rows=count(), "
       "WithContent=countif(isnotnull(Content) and tostring(Content) !in ('', '{}', 'null')), "
       "WithTitle=countif(isnotempty(Title)), WithText=countif(isnotempty(AlarmText))")
row = json.loads(az("monitor", "log-analytics", "query", "-w", wid, "--analytics-query", kql, "-o", "json"))
if not row:
    print("no rows yet: cannot judge (exit 2)")
    sys.exit(2)
rows, filled = int(row[0]["Rows"]), int(row[0]["WithContent"])
print(f"rows={rows} content_filled={filled} ratio={filled / rows:.2f} title={row[0]['WithTitle']} alarm_text={row[0]['WithText']}" if rows else "rows=0")
if not rows:
    sys.exit(2)
if filled == 0:
    print("FAIL: Content is empty in every row")
    sys.exit(1)
print("OK")
