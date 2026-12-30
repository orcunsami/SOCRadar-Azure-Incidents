"""Break the IOC Enrichment playbook in a copy; test_ioc_enrichment.py must fail each time."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = "Playbooks/SOCRadar-IOC-Enrichment/azuredeploy.json"


def edit(path, change):
    data = json.loads(path.read_text(encoding="utf-8"))
    before = json.dumps(data)
    change(data)
    assert json.dumps(data) != before, "mutation not applied"
    path.write_text(json.dumps(data), encoding="utf-8")


def flow(data):
    return next(r for r in data["resources"] if r["type"] == "Microsoft.Logic/workflows")["properties"]["definition"]


def timer(data):
    return flow(data)["triggers"]["New_SOCRadar_incidents"]


def swap(holder, key, old, new):
    holder[key] = holder[key].replace(old, new)


CASES = [
    ("on by default", "azuredeploy.json", lambda d: d["parameters"]["DeployIocEnrichment"].update(defaultValue=True)),
    ("installed always", "azuredeploy.json", lambda d: next(r for r in d["resources"] if r["name"] == "deploy-ioc-enrichment").pop("condition")),
    ("every incident, not only SOCRadar", PLAYBOOK, lambda d: swap(timer(d)["inputs"]["queries"], "$filter", "properties/labels/any(l: l/labelName eq 'SOCRadar') and ", "")),
    ("closed incidents too", PLAYBOOK, lambda d: swap(timer(d)["inputs"]["queries"], "$filter", " and properties/status ne 'Closed'", "")),
    ("no tag check on the timer", PLAYBOOK, lambda d: timer(d).pop("conditions")),
    ("no split", PLAYBOOK, lambda d: timer(d).pop("splitOn")),
    ("no timer", PLAYBOOK, lambda d: flow(d)["triggers"].pop("New_SOCRadar_incidents") and flow(d)["triggers"].update(New_SOCRadar_incidents={"inputs": {"queries": {"$filter": "", "$top": ""}}})),
    ("tag write without etag", PLAYBOOK, lambda d: flow(d)["actions"]["Tag_If_Needed"]["actions"]["Tag_Incident"]["inputs"]["body"].pop("etag")),
    ("another tag is written", PLAYBOOK, lambda d: swap(flow(d)["actions"]["Tag_If_Needed"]["actions"]["Tag_Incident"]["inputs"]["body"], "properties", "SOCRadar-IOC-Enriched", "Other")),
    ("a lost race goes on", PLAYBOOK, lambda d: flow(d)["actions"]["Stop_If_Not_Tagged"]["actions"].clear()),
    ("two actions share a name", PLAYBOOK, lambda d: flow(d)["actions"]["Stop_If_Not_Tagged"]["actions"].update(Already_Enriched={"type": "Compose"})),
    ("the tag write is retried", PLAYBOOK, lambda d: flow(d)["actions"]["Tag_If_Needed"]["actions"]["Tag_Incident"]["inputs"].pop("retryPolicy")),
    ("other products' incidents are tagged", PLAYBOOK, lambda d: swap(flow(d)["actions"]["Tag_If_Needed"]["expression"]["and"][0]["equals"], 0, "[SOCRadar]", "")),
    ("a text in brackets that ARM reads as an expression", PLAYBOOK, lambda d: flow(d)["actions"]["Incident_Id"].update(inputs="[SOCRadar]")),
    ("lookups start before the stop check", PLAYBOOK, lambda d: flow(d)["actions"]["Init_Pending"].update(runAfter={})),
    ("a throttled tag write goes on to the lookups", PLAYBOOK, lambda d: swap(flow(d)["actions"]["Stop_If_Not_Tagged"]["expression"]["and"][0]["equals"], 0, "'Succeeded'", "'Failed'")),
    ("a throttled tag write ends quietly", PLAYBOOK, lambda d: flow(d)["actions"]["Stop_If_Not_Tagged"]["actions"]["If_Another_Run_Has_It"]["expression"]["or"][0]["equals"].__setitem__(1, 429)),
    ("untagged incidents never start again", PLAYBOOK, lambda d: timer(d)["conditions"][0].update(expression="@not(contains(string(triggerBody()?['properties']?['labels']), 'SOCRadar'))")),
    ("one check a day", PLAYBOOK, lambda d: timer(d)["recurrence"].update(frequency="Day", interval=1)),
    ("incident entities ignored", PLAYBOOK, lambda d: swap(flow(d)["actions"]["Filter_Platform_Links"]["inputs"], "from", "body('Read_Entities')?['entities']", "null")),
]

missed = 0
for label, name, change in CASES:
    with tempfile.TemporaryDirectory() as folder:
        for path in ("azuredeploy.json", PLAYBOOK):
            target = Path(folder) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / path, target)
        edit(Path(folder) / name, change)
        run = subprocess.run([sys.executable, str(ROOT / "tests/test_ioc_enrichment.py"), folder], capture_output=True, text=True)
        caught = run.returncode == 1 and "FAIL " in run.stdout
        missed += not caught
        print(f"{'caught' if caught else 'MISSED'}  {label}")
sys.exit(f"{missed} mutation(s) missed" if missed else 0)
