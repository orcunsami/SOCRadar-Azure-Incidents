#!/usr/bin/env python3
"""Read-only KQL checks on a test Log Analytics workspace.

Run: python3 tests/test_incident_content_kql.py <test-workspace-customer-id>
Only synthetic descriptions and live aggregate counts leave the query engine.
"""
import json
import subprocess
import sys

from arm_query import render
from mutate_alert_backed import all_rules, ROOT, IMPORT


def query(workspace, kql):
    result = subprocess.run(
        ["az", "monitor", "log-analytics", "query", "-w", workspace,
         "--analytics-query", kql, "-o", "json"],
        capture_output=True, text=True, timeout=90,
    )
    if result.returncode:
        raise RuntimeError(f"KQL failed (exit {result.returncode})")
    return json.loads(result.stdout)


def rules(path):
    with open(path) as handle:
        return [render(rule["properties"]["query"], False)
                for rule in all_rules(json.load(handle))]


def main(workspace):
    queries = rules(ROOT)
    assert queries == rules(IMPORT)
    assert all(len(kql) < 10000 for kql in queries)
    other = next(kql for kql in queries if '| where AlarmCategory == "Other"' in kql)
    block = other[other.index("| mv-apply with_itemindex=SourceOrder"):other.index("| project ")]
    fixture = r'''datatable(AlarmId:string, Content:dynamic, AlarmText:string, AlarmContent:dynamic)
[
 "card", dynamic({"bank":"Example Bank","bin_number":"411111","card_number":"4111111111111111","country":"TR","discover_date":"2026-12-23","expiration_date":"12/30","content_preview":"line 1\nline 2","asset":"primary","nullable":null,"empty":""}), "detail 1\ndetail 2", dynamic({"Asset":"fallback","Tags":["test"]}),
 "empty", dynamic({}), "", dynamic({}),
 "null", dynamic(null), "detail", dynamic({"Asset":"legacy"}),
 "nested", dynamic({"outer":{"password":"fake-secret"},"other":[{"token":"fake-token"}],"escaped":{"a\"password":"fake-escaped"},"safe":"password reset"}), "detail", dynamic({})
]
| union (print AlarmId="long", Content=bag_pack("bank","Example Bank","content_preview",strcat_array(repeat("Türkçe😀",1500),"")), AlarmText="detail", AlarmContent=dynamic({}))
| union (print AlarmId="long-details", Content=dynamic({}), AlarmText=strcat_array(repeat("a",9000),""), AlarmContent=dynamic({}))
| extend AlarmMainType="Fraud Protection", AlarmSubType="Creditcard Leak", Severity="HIGH", Status="OPEN", AlarmDate="2026-12-23", AlarmUrl=strcat("https://example.invalid/alarm/",AlarmId)
'''
    rows = query(workspace, fixture + block + "| project AlarmId, AlarmDescription")
    descriptions = {row["AlarmId"]: row["AlarmDescription"] for row in rows}
    assert len(rows) == len(descriptions) == 6
    for alarm, desc in descriptions.items():
        assert len(desc.encode("utf-8")) <= 5000
        assert "\n\nSOCRadar severity: HIGH\n\n" in desc
        assert desc.endswith(f"https://example.invalid/alarm/{alarm}")
    card = descriptions["card"]
    for line in ("bank: Example Bank", "bin number: 411111", "card number: 4111111111111111",
                 "country: TR", "discover date: 2026-12-23", "expiration date: 12/30",
                 "content preview: line 1\nline 2", "Details:\ndetail 1\ndetail 2", "asset: primary"):
        assert line in card, line
    assert "fallback" not in card and "nullable:" not in card and "empty:" not in card
    assert "Content:" not in descriptions["empty"]
    assert "Asset: legacy" in descriptions["null"]
    nested = descriptions["nested"]
    assert nested.count("(see Content in SOCRadar_Alarms_CL)") == 3
    assert "fake-secret" not in nested and "fake-token" not in nested and "fake-escaped" not in nested and "safe: password reset" in nested
    for alarm in ("long", "long-details"):
        assert "...\n\nSOCRadar severity:" in descriptions[alarm]
    assert "bank: Example Bank" in descriptions["long"]
    legacy = query(workspace, fixture + '| where AlarmId == "null" | project-away Content\n' + block
                   + "| project AlarmDescription")
    assert len(legacy) == 1 and legacy[0]["AlarmDescription"] == descriptions["null"]
    print("Synthetic: 7/7; all marker/link/byte and content assertions passed.")
    print(card)

    # Sample at most 149 distinct alarms so the production take limit cannot hide an input.
    # Test each complete classifier and description tail, bypassing only scheduling/dedup filters.
    totals = dict(inputs=0, outputs=0, markers=0, links=0, max_bytes=0)
    for kql in queries:
        start = kql.index("| extend AlarmUrl")
        end = kql.index("| extend MonitoredAsset")
        prefix = kql[start:end]
        body = kql[end:]
        live = ("let Sample=materialize(SOCRadar_Alarms_CL | where isnotempty(AlarmId)"
                " | summarize arg_max(TimeGenerated, *) by AlarmId | order by AlarmId asc | take 149);\n"
                "let Eligible=materialize(Sample\n" + prefix + ");\n"
                "let Output=materialize(Eligible\n" + body + ");\n"
                "Output | summarize outputs=count(), markers=countif(AlarmDescription contains "
                'strcat("\\n\\nSOCRadar severity: ",toupper(Severity),"\\n\\n")), '
                "links=countif(AlarmDescription endswith AlarmUrl), "
                "max_bytes=coalesce(max(string_size(AlarmDescription)),0)"
                " | extend inputs=toscalar(Eligible | count)")
        result = query(workspace, live)[0]
        values = {key: int(result[key] or 0) for key in totals}
        assert values["inputs"] == values["outputs"] == values["markers"] == values["links"]
        assert values["max_bytes"] <= 5000
        for key in totals:
            totals[key] = max(totals[key], values[key]) if key == "max_bytes" else totals[key] + values[key]
        print("Live rule:", values)
    assert totals["inputs"] > 0
    print("Live totals:", totals)


if __name__ == "__main__":
    main(sys.argv[1])
