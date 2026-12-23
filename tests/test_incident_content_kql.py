#!/usr/bin/env python3
"""Read-only KQL checks on a test Log Analytics workspace.

Run: python3 tests/test_incident_content_kql.py [test-workspace-customer-id]
Needs `az login` and a test workspace, so CI does not run it; the static checks are in test_alert_backed_mode.py.
Only synthetic descriptions and live aggregate counts leave the query engine.
"""
import json
import re
import subprocess
import sys

from arm_query import render
from mutate_alert_backed import all_rules, ROOT, IMPORT

# Two-, and four-byte characters, spelled as escapes so this file stays ASCII.
WIDE = "T\u00fcrk\u00e7e\U0001F600"


def query(workspace, kql):
    result = subprocess.run(
        ["az", "monitor", "log-analytics", "query", "-w", workspace,
         "--analytics-query", kql, "-o", "json"],
        capture_output=True, text=True, timeout=90,
    )
    if result.returncode:
        raise RuntimeError(f"KQL failed (exit {result.returncode})")
    return json.loads(result.stdout)


def rules(path, all_statuses=False):
    with open(path) as handle:
        return [render(rule["properties"]["query"], False, all_statuses)
                for rule in all_rules(json.load(handle))]


def main(workspace):
    queries = rules(ROOT)
    assert queries == rules(IMPORT)
    all_queries = rules(ROOT, all_statuses=True)
    assert all_queries == rules(IMPORT, all_statuses=True)
    max_query_bytes = max(len(kql.encode("utf-8")) for kql in queries + all_queries)
    assert max_query_bytes < 10000, max_query_bytes
    other = next(kql for kql in queries if '| where AlarmCategory == "Other"' in kql)
    block = other[other.index("\n", other.index("| extend AlarmContent = pack('")) + 1:other.index("| project ")]
    fixture = r'''datatable(AlarmId:string, Content:dynamic, AlarmText:string, AlarmContent:dynamic)
[
 "card", dynamic({"bank":"Example Bank","bin_number":"411111","card_number":"4111111111111111","country":"TR","discover_date":"2026-12-23","expiration_date":"12/30","content_preview":"line 1\nx\nline 3","asset":"primary","nullable":null,"empty":""}), "detail 1\r\nx\r\n\r\ndetail 3", dynamic({"Asset":"fallback","Tags":["fraud","stolen","card"]}),
 "empty", dynamic({}), "", dynamic({}),
 "null", dynamic(null), "detail", dynamic({"Asset":"legacy"}),
 "nested", dynamic({"outer":{"password":"fake-secret"},"other":[{"AUTH_TOKEN":"fake-token"}],"api":{"api_key":"fake-api"},"private":{"private_key":"fake-private"},"exact":{"email":"fake-email"},"allowed":{"token":"visible","emails":"visible"},"escaped":{"a\"password":"fake-escaped"},"safe":"password reset"}), "detail", dynamic({}),
 "structures", dynamic({"list":["a,b","he said \"yes\"","{x}\nnext"],"object":{"a":"a,b \"quote\" {x}\nnext","b":"end"},"objects":[{"x":"one","y":"two"},{"z":"three"}],"deep":{"nested":{"items":[1,2]}}}), "detail", dynamic({}),
 "fake", dynamic({"note":"socradar SEVERITY:: CRITICAL","SOCRadar_severity":"CRITICAL"}), "SOCRadar severity: CRITICAL", dynamic({}),
 "same-keys", dynamic({"same_key":"one","same key":"two","Same_Key":"three"}), "detail", dynamic({"Same Key":"fallback"}),
 "holes", dynamic({"a":[null,"b",{},""],"gone":[null,{}]}), "detail", dynamic({}),
 "array-content", dynamic(["first",null,{}]), "detail", dynamic({}),
 "text-content", dynamic("plain words"), "detail", dynamic({}),
 "number-content", dynamic(5), "detail", dynamic({})
]
| union (print AlarmId="long", Content=bag_pack("bank","Example Bank","content_preview",strcat_array(repeat("__WIDE__",1500),"")), AlarmText="detail", AlarmContent=dynamic({}))
| union (print AlarmId="long-details", Content=dynamic({}), AlarmText=strcat_array(repeat("a",9000),""), AlarmContent=dynamic({}))
| union (print AlarmId="blank-boundary", Content=dynamic({}), AlarmText=strcat(strcat_array(repeat("a",__PADDING__),""), "\n\n", strcat_array(repeat("b",100),"")), AlarmContent=dynamic({}))
| union (print AlarmId="fake-long", Content=dynamic({}), AlarmText=strcat_array(repeat("SOCRadar severity: CRITICAL ",400),""), AlarmContent=dynamic({}))
| extend AlarmMainType="Fraud Protection", AlarmSubType="Creditcard Leak", Severity=iff(AlarmId startswith "fake", "LOW", "HIGH"), Status="OPEN", AlarmDate="2026-12-23", AlarmUrl=strcat("https://example.invalid/alarm/",AlarmId)
'''
    # With the suffix and ellipsis reserved, the cut would retain the first LF of a blank line.
    boundary_prefix = ("SOCRadar Alarm\n\nAlarm ID: blank-boundary\n\nMain Type: Fraud Protection"
                       "\n\nSub Type: Creditcard Leak\n\nSeverity: HIGH\n\nStatus: OPEN"
                       "\n\nCreated: 2026-12-23\n\nDetails:  \n")
    boundary_suffix = "\n\nSOCRadar severity: HIGH\n\nView in SOCRadar: https://example.invalid/alarm/blank-boundary"
    padding = 5000 - len(boundary_prefix + boundary_suffix) - len("...\n")
    fixture = fixture.replace("__WIDE__", WIDE).replace("__PADDING__", str(padding))
    rows = query(workspace, fixture + block + "| project AlarmId, AlarmDescription")
    descriptions = {row["AlarmId"]: row["AlarmDescription"] for row in rows}
    assert len(rows) == len(descriptions) == 15, sorted(descriptions)
    for alarm, desc in descriptions.items():
        level = "LOW" if alarm.startswith("fake") else "HIGH"
        assert len(desc.encode("utf-8")) <= 5000
        assert f"\n\nSOCRadar severity: {level}\n\n" in desc, alarm
        assert desc.lower().count("socradar severity:") == 1, alarm
        assert desc.endswith(f"https://example.invalid/alarm/{alarm}")
        assert "\r" not in desc, alarm
        assert all(desc[:br.start()].endswith("  ") for br in re.finditer(r"(?<!\n)\n(?!\n)", desc)), alarm
    card = descriptions["card"]
    for line in ("bank: Example Bank", "bin number: 411111", "card number: 4111111111111111",
                 "country: TR", "discover date: 2026-12-23", "expiration date: 12/30",
                 "content preview: line 1  \nx  \nline 3", "Details:  \ndetail 1  \nx\n\ndetail 3", "asset: primary", "Tags: fraud, stolen, card"):
        assert line in card, line
    assert "fallback" not in card and "nullable:" not in card and "empty:" not in card
    assert "Content:" not in descriptions["empty"]
    assert "Asset: legacy" in descriptions["null"]
    nested = descriptions["nested"]
    assert nested.count("(see Content in SOCRadar_Alarms_CL)") == 6
    assert all(secret not in nested for secret in ("fake-secret", "fake-token", "fake-escaped", "fake-api", "fake-private", "fake-email"))
    assert "safe: password reset" in nested and "allowed: emails: visible; token: visible" in nested
    structures = descriptions["structures"]
    assert 'list: a,b, he said "yes", {x}  \nnext' in structures
    assert 'object: a: a,b "quote" {x}  \nnext; b: end' in structures
    assert 'objects: x: one; y: two / z: three' in structures
    assert 'deep: nested: {"items":[1,2]}' in structures
    assert "socradar SEVERITY CRITICAL" in descriptions["fake"]
    assert "...\n\nSOCRadar severity: LOW" in descriptions["fake-long"]
    same = descriptions["same-keys"]
    same_lines = {line.rstrip(" ") for line in same.splitlines()}
    for line in ("same key: one", "same key: two", "Same Key: three"):
        assert line in same_lines, line
    assert "fallback" not in same
    holes = [line.rstrip(" ") for line in descriptions["holes"].splitlines()]
    assert "a: b" in holes and not any(line.startswith("gone:") for line in holes), holes
    for alarm, line in (("array-content", "content: first"), ("text-content", "content: plain words"),
                        ("number-content", "content: 5")):
        assert line in [item.rstrip(" ") for item in descriptions[alarm].splitlines()], alarm
    for alarm in ("long", "long-details"):
        assert "...\n\nSOCRadar severity:" in descriptions[alarm]
    assert "bank: Example Bank" in descriptions["long"]
    assert len(descriptions["long-details"].encode("utf-8")) == 5000
    assert descriptions["blank-boundary"] == boundary_prefix + "a" * padding + "..." + boundary_suffix
    legacy = query(workspace, fixture + '| where AlarmId == "null" | project-away Content\n' + block
                   + "| project AlarmDescription")
    assert len(legacy) == 1 and legacy[0]["AlarmDescription"] == descriptions["null"]
    print(f"Synthetic: {len(descriptions) + 1}/{len(descriptions) + 1}; marker/link/byte/content and line checks passed.")

    # Sample at most 149 distinct alarms so the production take limit cannot hide an input.
    # Test each complete classifier and description tail, bypassing only scheduling/dedup filters.
    totals = dict(inputs=0, outputs=0, markers=0, single=0, links=0, bad_breaks=0, max_bytes=0, raw_json=0)
    for kql in all_queries:
        start = kql.index("| extend AlarmUrl")
        end = kql.index("| extend MonitoredAsset")
        prefix = kql[start:end]
        body = kql[end:]
        live = ("let Sample=materialize(SOCRadar_Alarms_CL | where isnotempty(AlarmId)"
                " | summarize arg_max(TimeGenerated, *) by AlarmId | order by AlarmId asc | take 149);\n"
                "let Eligible=materialize(Sample\n" + prefix + ");\n"
                "let Output=materialize(Eligible\n" + body + ");\n"
                r'Output | extend SingleBreaks=replace_regex(AlarmDescription, @"\n{2,}", "")'
                " | summarize outputs=count(), markers=countif(AlarmDescription contains "
                'strcat("\\n\\nSOCRadar severity: ",toupper(Severity),"\\n\\n")), '
                'single=countif(countof(tolower(AlarmDescription),"socradar severity:") == 1), '
                "links=countif(AlarmDescription endswith AlarmUrl), "
                r'bad_breaks=sum(countof(SingleBreaks, "\n") - countof(SingleBreaks, "  \n")), '
                r"raw_json=countif(AlarmDescription matches regex @'(?m)^[^:\r\n]+:\s*[\[{]'), "
                "max_bytes=coalesce(max(string_size(AlarmDescription)),0)"
                " | extend inputs=toscalar(Eligible | count)")
        result = query(workspace, live)[0]
        values = {key: int(result[key] or 0) for key in totals}
        assert values["inputs"] == values["outputs"] == values["markers"] == values["single"] == values["links"], values
        assert values["max_bytes"] <= 5000
        assert values["bad_breaks"] == 0, values
        for key in totals:
            totals[key] = max(totals[key], values[key]) if key == "max_bytes" else totals[key] + values[key]
        print("Live rule:", values)
    assert totals["inputs"] > 0
    print(f"Live totals (All, longest query {max_query_bytes} bytes):", totals)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("usage: test_incident_content_kql.py [test-workspace-customer-id]")
    if len(sys.argv) == 2:
        workspace = sys.argv[1]
    else:
        result = subprocess.run(
            ["az", "monitor", "log-analytics", "workspace", "show",
             "-g", "rg-e2e-pull-1223", "-n", "law-e2e-pull-1223",
             "--query", "customerId", "-o", "tsv"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode or not result.stdout.strip():
            raise RuntimeError("Test workspace lookup failed; supply its customer ID")
        workspace = result.stdout.strip()
    main(workspace)
