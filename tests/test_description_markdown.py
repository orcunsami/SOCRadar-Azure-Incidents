#!/usr/bin/env python3
"""Check the Direct Markdown table, complete-row budget and JSON fallback."""

import base64
from copy import deepcopy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
CONTENT = "items('For_Each_Alarm')?['content']"
LF = "decodeUriComponent('%0A')"
CR = "decodeUriComponent('%0D')"
FENCE = chr(96) * 3
TABLE_FRAME = "\n\nContent:\n\n| Field | Value |\n|---|---|\n"
CODE_OPEN = "\n\nContent:\n\n" + FENCE + "\n"
CODE_CLOSE = "\n" + FENCE
FRAME_BYTES = max(len(TABLE_FRAME), len(CODE_OPEN) + len(CODE_CLOSE))
ESCAPES = (
    ("*", r"\*"), ("_", r"\_"), (chr(96), chr(92) + chr(96)), ("~", r"\~"),
    ("[", r"\["), ("]", r"\]"), ("<", "&lt;"), (">", "&gt;"), ("|", r"\|"),
)


def find(node, name):
    if isinstance(node, dict):
        if name in node:
            return node[name]
        for child in node.values():
            found = find(child, name)
            if found is not None:
                return found
    elif isinstance(node, list):
        for child in node:
            found = find(child, name)
            if found is not None:
                return found


def escape_expression(expr):
    backslash = "decodeUriComponent('%5C')"
    expr = f"replace(replace({expr}, {backslash}, concat({backslash}, {backslash})), '&', '&amp;')"
    for literal, escaped in ESCAPES:
        expr = f"replace({expr}, '{literal}', '{escaped}')"
    return f"replace(replace(replace({expr}, concat({CR}, {LF}), {LF}), {CR}, {LF}), {LF}, '<br>')"


def output(name):
    return f"outputs('{name}')"


def upper(expr):
    return f"div(mul(length(base64({expr})), 3), 4)"


def bounded(candidate, budget):
    excess = f"max(0, sub({upper(candidate)}, {budget}))"
    return f"take({candidate}, max(0, sub(length({candidate}), {excess}), div({budget}, 4)))"


def validate(acts):
    gate = acts["Check_If_Open_Status"]
    description = "@outputs('Direct_Description')"
    assert gate["actions"]["Create_New_Incident"]["inputs"]["body"]["description"] == description
    assert gate["else"]["actions"]["Build_Base_Properties"]["inputs"]["description"] == description
    assert gate["runAfter"] == {"Direct_Description": ["Succeeded"]}
    assert all(f"'{literal}', '{escaped}'" in acts["Select_Detail_Words"]["inputs"]["select"]
               for literal, escaped in ESCAPES)

    fmt = acts["Format_Content"]["actions"]
    assert "count(/r/*) = 1" in fmt["Content_Nodes"]["inputs"], "single-key objects need an array"
    assert fmt["Select_Content_Keys"]["inputs"]["select"] == "@xpath(xml(item()), 'name(/*)')"
    keys = "@union(body('Select_Content_Keys'), body('Select_Content_Keys'))"
    assert fmt["Select_Content_Entries"]["inputs"] == {
        "from": keys,
        "select": f"@slice(string(setProperty(json('{{}}'), item(), {CONTENT}?[item()])), 1, -1)",
    }
    assert fmt["Select_Content_Rows"]["inputs"]["from"] == keys, "every key must get a row"
    label = escape_expression("replace(item(), '_', ' ')")
    value = escape_expression(f"string(coalesce({CONTENT}?[item()], 'null'))")
    assert fmt["Select_Content_Rows"]["inputs"]["select"] == f"@concat('| ', {label}, ' | ', {value}, ' |')", "preserve and escape each cell"
    raw = f"string(coalesce({CONTENT}, ''))"
    proof = f"equals(concat('{{', join(body('Select_Content_Entries'), ','), '}}'), {raw})"
    table = fmt["Content_Table"]["inputs"]
    assert proof in table and f"concat(join(body('Select_Content_Rows'), {LF}), {LF})" in table
    assert acts["Direct_Content_Rows"]["inputs"] == "@coalesce(actions('Content_Table')?['outputs'], '')"
    assert set(acts["Direct_Content_Rows"]["runAfter"]["Format_Content"]) == {"Succeeded", "Failed", "TimedOut", "Skipped"}

    header = output("Direct_Description_Header")
    link = output("Direct_Description_Link")
    budget = output("Direct_Description_Budget")
    assert "'Severity: '" in acts["Direct_Description_Body"]["inputs"]
    assert "'Severity: '" in acts["Direct_Description_Header"]["inputs"]
    body_and_link = upper(f"concat({output('Direct_Description_Body')}, {link})")
    assert f"lessOrEquals({body_and_link}, 5000)" in acts["Direct_Description_Header"]["inputs"]
    note = (f"items('For_Each_Alarm')?['alarm_id'], if(parameters('EnableAlarmsTable'), concat({LF}, {LF}, "
            f"'Full alarm data is in Log Analytics:  ', {LF}, 'SOCRadar_Alarms_CL | where tolong(AlarmId) == ', "
            "items('For_Each_Alarm')?['alarm_id']), ''))")
    assert acts["Direct_Description_Link"]["inputs"].endswith(note), "the Log Analytics note ends the description"
    header_and_link = upper(f"concat({header}, {link})")
    assert acts["Direct_Description_Budget"]["inputs"] == f"@max(0, sub(5000, {header_and_link}))"
    content_budget = output("Direct_Content_Budget")
    candidate = output("Direct_Content_Candidate")
    capped = output("Direct_Content_Capped")
    rows = output("Direct_Content_Rows")
    assert acts["Direct_Content_Budget"]["inputs"] == f"@max(0, sub({budget}, {FRAME_BYTES}))"
    assert acts["Direct_Content_Candidate"]["inputs"] == f"@take({rows}, {content_budget})"
    assert acts["Direct_Content_Capped"]["inputs"] == f"@{bounded(candidate, content_budget)}"
    fallback = output("Direct_Content_Fallback_Candidate")
    assert acts["Direct_Content_Fallback_Candidate"]["inputs"] == f"@take(if(equals({raw}, '{{}}'), '', {raw}), {content_budget})"
    result = acts["Content_Markdown"]["inputs"]
    assert "'| Field | Value |'" in result and "'|---|---|'" in result, "restore the table and separator"
    assert f"if(contains({capped}, {LF})" in result and f"take({capped}, max(0, lastIndexOf({capped}, {LF})))" in result
    assert f"'{FENCE}', {LF}, {bounded(fallback, content_budget)}, {LF}, '{FENCE}'" in result, "fallback must retain both fences"
    formatted = output("Content_Markdown")
    details = output("Direct_Details_Candidate")
    details_budget = output("Direct_Details_Budget")
    assert acts["Direct_Details_Budget"]["inputs"] == f"@max(0, sub({budget}, {upper(formatted)}))"
    assert acts["Direct_Details_Candidate"]["inputs"] == f"@take(if(empty({output('Details_Markdown')}), 'No details', {output('Details_Markdown')}), {details_budget})"
    assert acts["Direct_Description"]["inputs"] == f"@concat({header}, {bounded(details, details_budget)}, {formatted}, {link})"


copies = []
for template in TEMPLATES:
    doc = json.loads((ROOT / template).read_text(encoding="ascii"))
    acts = find(doc, "Check_If_Already_Exists")["else"]["actions"]
    validate(acts)
    names = list(acts)[list(acts).index("Format_Content"):list(acts).index("Check_If_Open_Status")]
    copies.append({name: acts[name] for name in names})
assert copies[0] == copies[1], "Direct actions differ between templates"


def code_only(acts):
    acts["Content_Markdown"]["inputs"] = f"@concat('{FENCE}', {output('Direct_Content_Capped')}, '{FENCE}')"


def drop_password(acts):
    rows = acts["Format_Content"]["actions"]["Select_Content_Rows"]["inputs"]
    rows["select"] = f"@if(equals(item(), 'password'), '', {rows['select'][1:]})"


def drop_note(acts):
    link = acts["Direct_Description_Link"]
    link["inputs"] = link["inputs"].replace("Full alarm data is in Log Analytics:  ", "")


for mutation in (code_only, drop_password, drop_note):
    broken = deepcopy(copies[0])
    broken["Select_Detail_Words"] = acts["Select_Detail_Words"]
    broken["Check_If_Open_Status"] = acts["Check_If_Open_Status"]
    mutation(broken)
    try:
        validate(broken)
    except AssertionError:
        continue
    raise AssertionError(f"Mutation survived: {mutation.__name__}")


def cell(value):
    value = value.replace("\\", "\\\\").replace("&", "&amp;")
    for literal, escaped in ESCAPES:
        value = value.replace(literal, escaped)
    return value.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>")


def upper_bytes(text):
    return len(base64.b64encode(text.encode("utf-8"))) * 3 // 4


def take(text, length):
    return text.encode("utf-16-le")[:max(0, length) * 2].decode("utf-16-le", errors="replace")


def cap(text, budget):
    prefix = take(text, budget)
    units = len(prefix.encode("utf-16-le")) // 2
    return take(prefix, max(budget // 4, units - max(0, upper_bytes(prefix) - budget)))


def render(content, available_keys, details, header, link):
    raw = json.dumps(content, ensure_ascii=False, separators=(",", ":")) if not isinstance(content, str) else content
    table = isinstance(content, dict) and list(content) == available_keys and bool(available_keys)
    values = (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
              for value in (content[key] for key in available_keys)) if table else ()
    rows = "".join(f"| {cell(key.replace('_', ' '))} | {cell(value)} |\n" for key, value in zip(available_keys, values))
    budget = max(0, 5000 - upper_bytes(header + link))
    candidate = cap(rows, max(0, budget - FRAME_BYTES))
    if "\n" in candidate:
        content_text = TABLE_FRAME + candidate[:candidate.rindex("\n")]
    else:
        fallback = cap(raw, max(0, budget - FRAME_BYTES))
        content_text = CODE_OPEN + fallback + CODE_CLOSE if fallback and raw != "{}" else ""
    return header + cap(details, max(0, budget - upper_bytes(content_text))) + content_text + link


header = "SOCRadar Alarm\n\nSeverity: HIGH\n\nAlarm Text:\n"
link = ("\n\nView in SOCRadar: https://example.invalid/alarm/1"
        "\n\nFull alarm data is in Log Analytics:  \nSOCRadar_Alarms_CL | where tolong(AlarmId) == 1")
sample = {"password": r"sample\|pass &lt;", "email": "sample@example.invalid",
          "credential_details": {"token": "sample-token"}, "notes": "first\r\n<x>"}
full = render(sample, list(sample), "details", header, link)
for line in (r"| password | sample\\\|pass &amp;lt; |", "| email | sample@example.invalid |",
             '| credential details | {"token": "sample-token"} |', "| notes | first<br>&lt;x&gt; |"):
    assert line in full, line
for fallback in ("plain string", {"password": "sample-pass", "@special": "kept"}, {"empty_array": []}):
    description = render(fallback, [], "details", header, link)
    assert CODE_OPEN in description and CODE_CLOSE + link in description
    if isinstance(fallback, dict):
        assert all(key in description for key in fallback)
for ch in ("a", "\u00fc", "\U0001f600"):
    sample["long"] = ch * 5000
    clipped = render(sample, list(sample), ch * 5000, header, link)
    assert len(clipped.encode("utf-8")) <= 5000 and clipped.startswith(header) and clipped.endswith(link)
    table = clipped.split(TABLE_FRAME)[1].removesuffix(link)
    assert "| password |" in table and "| long |" not in table
    assert all(line.startswith("| ") and line.endswith(" |") for line in table.splitlines())
    huge_first = render({"password": ch * 7000}, ["password"], "", header, link)
    assert len(huge_first.encode("utf-8")) <= 5000
    assert CODE_OPEN + '{"password":"' + ch * 100 in huge_first and huge_first.endswith(CODE_CLOSE + link)
print("Direct table, JSON fallback, complete rows and 5000-byte guard verified; 3/3 mutations caught.")
