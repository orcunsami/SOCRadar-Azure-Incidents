#!/usr/bin/env python3
"""Prove the row-size test catches each way of losing an alarm row again."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def change(text, old, new):
    """Replace and insist that something was there to replace."""
    changed = text.replace(old, new)
    if changed == text:
        raise SystemExit("mutation did not apply: " + old)
    return changed


def post_bodies(doc):
    for node in walk(doc):
        for name in ("Ingest_To_Custom_Table", "Ingest_Alarm_Row"):
            if isinstance(node.get(name), dict) and node[name].get("type") == "Http":
                yield node, name


def mutate(doc, kind):
    for node, name in list(post_bodies(doc)):
        prefix = "Compose_Alert" if name == "Ingest_Alarm_Row" else "Compose_Direct"
        post = node[name]["inputs"]
        tier = node[prefix + "_Alarm_Row_250k"]["inputs"]
        if kind == "copy not counted":
            post["body"], count = re.subn(
                r"add\((div\(mul\(length\(base64\(string\(outputs\('\w+'\)\)\)\),3\),4\)),"
                r"div\(mul\(length\(base64\(string\(outputs\('\w+'\)\?\['AlarmPayload'\]\)\)\),3\),4\)\)",
                r"\1", post["body"])
            if count != 3:
                raise SystemExit("mutation did not apply: copy")
        elif kind == "threshold at 1,000,000":
            post["body"] = change(change(change(post["body"], ",300000)", ",1000000)"), ",750000)", ",1000000)"),
                                  ",900000)", ",1000000)")
        elif kind == "object not stringified":
            tier["AlarmPayload"] = change(tier["AlarmPayload"],
                                          "take(string(items('%s')?['alarm_related_assets']),250000)" % loop_of(prefix),
                                          "items('%s')?['alarm_related_assets']" % loop_of(prefix))
        elif kind == "rule field dropped":
            del node[prefix + "_Alarm_Row_Rule_Fields"]["inputs"]["cve_id"]
        elif kind == "only one path fixed" and name == "Ingest_Alarm_Row":
            post["body"] = "@createArray(outputs('Compose_Alert_Alarm_Row'))"
        elif kind == "content guard removed":
            node[prefix + "_Alarm_Row_Parts"]["inputs"]["content"] = "@items('%s')?['content']" % loop_of(prefix)
        elif kind == "marker lost in one step":
            tier65 = node[prefix + "_Alarm_Row_65k"]["inputs"]
            tier65["AlarmPayload"] = "@removeProperty(%s, 'row_shortened')" % tier65["AlarmPayload"][1:]
        elif kind == "top level beats content":
            fields = node[prefix + "_Alarm_Row_Rule_Fields"]["inputs"]
            content = "outputs('%s_Alarm_Row_Parts')?['content']?['cve_id']" % prefix
            top = "items('%s')?['cve_id']" % loop_of(prefix)
            fields["cve_id"] = change(fields["cve_id"], "coalesce(%s, %s)" % (content, top),
                                      "coalesce(%s, %s)" % (top, content))
        elif kind == "related object kept in the middle step":
            tier65 = node[prefix + "_Alarm_Row_65k"]["inputs"]
            item = "items('%s')?['alarm_related_entities']" % loop_of(prefix)
            tier65["AlarmPayload"] = change(tier65["AlarmPayload"], "take(string(%s),65000)" % item, item)
        elif kind == "text cut to 1,000 in the smallest step":
            tier30 = node[prefix + "_Alarm_Row_30k"]["inputs"]
            tier30["AlarmText"] = change(tier30["AlarmText"], "65000", "1000")
        elif kind == "smallest step cuts too long":
            tier30 = node[prefix + "_Alarm_Row_30k"]["inputs"]
            tier30["AlarmPayload"] = change(change(tier30["AlarmPayload"], "),5000),take(", "),10000),take("),
                                            ",5000),items(", ",10000),items(")
        elif kind == "smallest step skipped":
            post["body"] = change(post["body"], "outputs('%s_Alarm_Row_30k')))))" % prefix,
                                  "outputs('%s_Alarm_Row_65k')))))" % prefix)


def drop_dcr_flag(doc):
    for node in walk(doc):
        if "ContentTruncated" in str(node.get("transformKql", "")):
            node["transformKql"] = change(node["transformKql"],
                                          " or tostring(AlarmPayload['row_shortened']) =~ 'true'", "")


def mutate_audit(doc, old, new):
    for node in walk(doc):
        for name in ("Log_Audit_Event", "Log_Enrichment_Failure", "Log_Alarm_Ingested_Event"):
            if isinstance(node.get(name), dict):
                row = node[name]["inputs"]["body"][0]
                row["FullAlarmJson"] = change(row["FullAlarmJson"], old, new)


AUDIT_KINDS = {"large audit copy sent whole": ("600000", "600000000"), "audit copy cut too early": ("600000", "60000"),
               "audit copy cut too long": ("65000", "650000")}


def loop_of(prefix):
    return "For_Each_Alarm_AlertBacked" if prefix == "Compose_Alert" else "For_Each_Alarm"


def run(kind):
    with tempfile.TemporaryDirectory(prefix="alarm-size-") as temp:
        for path in TEMPLATES:
            doc = json.loads((REPO / path).read_text(encoding="ascii"))
            if kind == "DCR ignores the marker":
                drop_dcr_flag(doc)
            elif kind in AUDIT_KINDS:
                mutate_audit(doc, *AUDIT_KINDS[kind])
            elif kind:
                mutate(doc, kind)
            target = Path(temp) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(doc, ensure_ascii=True), encoding="ascii")
        return subprocess.run([sys.executable, str(REPO / "tests/test_alarm_row_size.py")],
                              env=dict(os.environ, ALARM_SIZE_REPO=temp), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


KINDS = (*AUDIT_KINDS, "copy not counted", "threshold at 1,000,000", "object not stringified", "rule field dropped",
         "only one path fixed", "content guard removed", "smallest step skipped",
         "marker lost in one step", "DCR ignores the marker", "top level beats content",
         "related object kept in the middle step", "text cut to 1,000 in the smallest step",
         "smallest step cuts too long")

control = run(None)
if control.returncode != 0:
    raise SystemExit("unmutated copy fails:\n" + control.stdout)
with ThreadPoolExecutor(max_workers=2) as pool:
    for kind, result in zip(KINDS, pool.map(run, KINDS)):
        if result.returncode == 0 or "ALARM ROW SIZE CHECK FAILED" not in result.stdout:
            raise SystemExit("mutation escaped: %s\n%s" % (kind, result.stdout[-2000:]))
        print("caught " + kind)
print("Alarm row size mutations: %d/%d caught." % (len(KINDS), len(KINDS)))
