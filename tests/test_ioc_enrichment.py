"""IOC Enrichment is optional, starts by itself and spends credits once per incident.

Usage: python3 tests/test_ioc_enrichment.py [root]
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
TAG = "SOCRadar-IOC-Enriched"
failures = []


def check(condition, message):
    if not condition:
        failures.append(message)


main = json.loads((ROOT / "azuredeploy.json").read_text(encoding="utf-8"))
playbook = json.loads((ROOT / "Playbooks/SOCRadar-IOC-Enrichment/azuredeploy.json").read_text(encoding="utf-8"))

# The one-click template: off by default, installs nothing when off.
check(main["parameters"]["DeployIocEnrichment"]["defaultValue"] is False, "IOC Enrichment must be off by default")
nested = [r for r in main["resources"] if r["name"] == "deploy-ioc-enrichment"]
check(len(nested) == 1, "expected one deploy-ioc-enrichment deployment")
if nested:
    check(nested[0].get("condition") == "[parameters('DeployIocEnrichment')]", "the playbook must depend on DeployIocEnrichment")
    props = nested[0]["properties"]
    check(props["expressionEvaluationOptions"]["scope"] == "inner", "the embedded template must use its own scope")
    check(props["template"]["parameters"].keys() >= props["parameters"].keys(), "a passed parameter is not declared")
    for name in ("SocradarApiKey", "SocradarIocApiKey"):
        check(props["template"]["parameters"][name]["type"] == "securestring", f"{name} must stay a securestring")
check(not any("automationRules" in r["type"] for r in playbook["resources"]),
      "a RunPlaybook automation rule fails in a first deployment: Microsoft Sentinel has no permission yet")

workflow = next(r for r in playbook["resources"] if r["type"] == "Microsoft.Logic/workflows")["properties"]["definition"]
triggers, actions = workflow["triggers"], workflow["actions"]
check(set(triggers) == {"Microsoft_Sentinel_incident", "New_SOCRadar_incidents"}, "unexpected triggers")
timer = triggers["New_SOCRadar_incidents"]
query = timer["inputs"]["queries"]
check(timer.get("splitOn") == "@triggerBody()?['value']", "one run per incident")
for part in ("labels/any(l: l/labelName eq 'SOCRadar')", "createdTimeUtc ge @{addMinutes(utcNow(), -60,", "status ne 'Closed'"):
    check(part in query["$filter"], f"the incident filter lost: {part}")
check(query["$top"] == "1000", "a busy hour must fit in one page")
expression = timer.get("conditions", [{}])[0].get("expression", "")
check(expression.startswith("@not(contains(") and TAG in expression, "tagged incidents must not start a run")



def names(block):
    for name, action in block.items():
        yield name
        for part in (action, action.get("else") or {}, action.get("default") or {}, *(action.get("cases") or {}).values()):
            yield from names(part.get("actions") or {})


def texts(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from texts(value)
    elif isinstance(node, list):
        for value in node:
            yield from texts(value)
    elif isinstance(node, str):
        yield node


for text in texts(playbook):
    if text.startswith("[") and text.endswith("]") and text not in ("[]",):
        check(re.match(r"\[(\[|[A-Za-z]+\()", text), f"ARM reads this text as an expression: {text}")

found = list(names(actions)) + list(triggers)
check(len(found) == len(set(found)), f"Logic Apps rejects duplicate names: {sorted({n for n in found if found.count(n) > 1})}")

# Tag first, look up later. A lost race or a failed tag ends a timer run before any lookup.
order = ["Incident_Id", "Read_Incident", "Stop_If_Already_Enriched", "Tag_If_Needed", "Stop_If_Not_Tagged", "Read_Entities", "Init_Pending"]
for before, after in zip(order, order[1:]):
    check(list(actions[after]["runAfter"]) == [before], f"{after} must run after {before}")
check(actions["Stop_If_Not_Tagged"]["runAfter"].get("Tag_If_Needed", []) == ["Succeeded", "Failed", "TimedOut"],
      "a failed tag must still reach the stop check")
for name, ends in (("Stop_If_Already_Enriched", ["Cancelled"]), ("Stop_If_Not_Tagged", ["Cancelled", "Failed"])):
    stop = actions[name]
    found_ends = [part.split('"')[0] for part in json.dumps(stop["actions"]).split('"runStatus": "')[1:]]
    check(found_ends == ends, f"{name} must end the run")
    check("empty(triggerBody()?['object'])" in json.dumps(stop["expression"]), f"{name} must not stop a run started by hand")
check(actions["Tag_If_Needed"]["actions"]["Tag_Incident"]["inputs"].get("retryPolicy") == {"type": "none"},
      "a repeated tag write fails on its own etag and loses the incident")
check("[SOCRadar]" in json.dumps(actions["Tag_If_Needed"]["expression"]), "only SOCRadar incidents get the tag")
check(actions["Read_Entities"]["runAfter"].get("Stop_If_Not_Tagged") == ["Succeeded"], "lookups must wait for the stop check")
body = actions["Tag_If_Needed"]["actions"]["Tag_Incident"]["inputs"]["body"]
check(body.get("etag") == "@body('Read_Incident')?['etag']", "the tag write must carry the etag")
check(TAG in body["properties"] and "union(" in body["properties"], "the tag must be added to the existing labels")
check("body('Read_Entities')?['entities']" in actions["Filter_Platform_Links"]["inputs"]["from"], "timer runs must use the incident entities")

if failures:
    for line in failures:
        print("FAIL " + line)
    sys.exit(1)
print("PASS: IOC Enrichment is optional and runs once per incident")
