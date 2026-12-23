#!/usr/bin/env python3
"""Pin the shared Direct description, original Content display, and UTF-8 budget."""

import base64
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")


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


def utf8_bound(text):
    return len(base64.b64encode(text.encode("utf-8"))) * 3 // 4


copies = []
for path in TEMPLATES:
    doc = json.loads((ROOT / path).read_text(encoding="ascii"))
    acts = find(doc, "Check_If_Already_Exists")["else"]["actions"]
    gate = acts["Check_If_Open_Status"]
    assert gate["actions"]["Create_New_Incident"]["inputs"]["body"]["description"] == "@outputs('Direct_Description')", path
    assert gate["else"]["actions"]["Build_Base_Properties"]["inputs"]["description"] == "@outputs('Direct_Description')", path
    assert gate["runAfter"] == {"Direct_Description": ["Succeeded"]}, path
    names = ("Select_Detail_Words", "Content_Markdown", "Details_Markdown",
             "Direct_Description_Link", "Direct_Description_Body", "Direct_Description")
    copies.append([acts[name] for name in names])
    content = acts["Content_Markdown"]["inputs"]
    original = "string(coalesce(items('For_Each_Alarm')?['content'], ''))"
    lf = "decodeUriComponent('%0A')"
    assert content == f"@if(empty({original}), '', concat('Content:', {lf}, {lf}, '    ', replace({original}, {lf}, concat({lf}, '    '))))", path
    words = acts["Select_Detail_Words"]["inputs"]
    assert "take(" not in words["from"] and "?['alarm_text']" in words["from"], path
    assert words["select"].startswith("@if(contains(item(), '://'), item(), "), path
    for char, escaped in (("*", r"\*"), ("_", r"\_"), ("\x60", "\\\x60"), ("~", r"\~"), ("[", r"\["),
                          ("]", r"\]"), ("<", "&lt;"), (">", "&gt;"), ("|", r"\|")):
        assert f"'{char}', '{escaped}'" in words["select"], path
    assert acts["Details_Markdown"]["inputs"] == "@join(body('Select_Detail_Words'), ' ')", path
    url = acts["Direct_Description_Link"]["inputs"]
    assert f"@concat({lf}, {lf}, 'View in SOCRadar: https://platform.socradar.com/app/company/" in url, path
    assert "'&field=alarmId&operator=equals&value=', items('For_Each_Alarm')?['alarm_id'])" in url, path
    body = acts["Direct_Description_Body"]["inputs"]
    assert body.startswith("@take(concat(") and body.endswith(", 5000)"), path
    assert all(fragment in body for fragment in ("'Severity: '", "outputs('Content_Markdown')",
                                                 "outputs('Details_Markdown')")), path
    b = "outputs('Direct_Description_Body')"
    link = "outputs('Direct_Description_Link')"
    excess = f"max(0, sub(add(div(mul(length(base64({b})), 3), 4), div(mul(length(base64({link})), 3), 4)), 5000))"
    assert acts["Direct_Description"]["inputs"] == f"@concat(take({b}, max(0, sub(length({b}), {excess}))), {link})", path

assert copies[0] == copies[1], "Direct description actions differ between templates"
suffix = "\n\nView in SOCRadar: https://example.invalid/alarm/1"
for character in ("a", "\u00fc", "\u20ac", "\U0001f600"):
    for count in (20, 1200, 4980, 5000):
        candidate = (character * count)[:5000]
        excess = max(0, utf8_bound(candidate) + utf8_bound(suffix) - 5000)
        result = candidate[:max(0, len(candidate) - excess)] + suffix
        assert len(result.encode("utf-8")) <= 5000 and result.endswith(suffix)
        if utf8_bound(candidate) + utf8_bound(suffix) <= 5000:
            assert result == candidate + suffix
print("Direct descriptions preserve Content and the link within the UTF-8 budget in both branches.")
