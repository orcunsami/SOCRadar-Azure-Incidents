#!/usr/bin/env python3
"""Prove the row-size test catches four ingestion regressions in isolated clones."""
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
COPIED = (*TEMPLATES, "tests/test_alarm_row_size.py")

def actions(node):
    if isinstance(node, dict):
        for k,v in node.items():
            if isinstance(v,dict) and "type" in v: yield k,v
            yield from actions(v)
    elif isinstance(node,list):
        for v in node: yield from actions(v)

def mutate(repo, kind):
    for path in TEMPLATES:
        file=repo/path; doc=json.loads(file.read_text())
        def walk(node):
            if isinstance(node,dict):
                for name,val in list(node.items()):
                    if name in ("Ingest_Alarm_Row","Ingest_To_Custom_Table") and isinstance(val,dict) and val.get("type")=="Http":
                        prefix="Compose_Alert" if name=="Ingest_Alarm_Row" else "Compose_Direct"
                        loop="For_Each_Alarm_AlertBacked" if name=="Ingest_Alarm_Row" else "For_Each_Alarm"
                        sibling=node
                        if kind=="payload": sibling[f"{prefix}_Alarm_Row"]["inputs"]["AlarmPayload"]=f"@items('{loop}')"
                        elif kind=="truncate": sibling[f"{prefix}_Alarm_Row_30k"]["inputs"]["AlarmText"]=f"@items('{loop}')?['alarm_text']"
                        elif kind=="bytes": val["inputs"]["body"]=val["inputs"]["body"].replace("length(base64(string(","length(string(").replace("))),3),4)","))")
                        elif kind=="tier2": val["inputs"]["body"]=val["inputs"]["body"].replace(f"outputs('{prefix}_Alarm_Row_30k')",f"outputs('{prefix}_Alarm_Row_250k')")
                    else: walk(val)
            elif isinstance(node,list):
                for val in node:walk(val)
        walk(doc); file.write_text(json.dumps(doc,indent=2,ensure_ascii=True)+'\n')

def run(kind):
    with tempfile.TemporaryDirectory(prefix=f"alarm-size-{kind}-") as temp:
        clone=Path(temp)/"repo"
        subprocess.run(["git","clone","--shared","--quiet",str(REPO),str(clone)],check=True,stdout=subprocess.DEVNULL)
        for rel in COPIED:
            dest=clone/rel; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(REPO/rel,dest)
        mutate(clone,kind)
        p=subprocess.run(["python3","tests/test_alarm_row_size.py"],cwd=clone,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        if p.returncode==0: raise SystemExit(f"mutation escaped: {kind}")
        print(f"caught {kind}")

with ThreadPoolExecutor(max_workers=3) as pool:
    futures=[pool.submit(run,k) for k in ("payload","truncate","bytes","tier2")]
    for f in as_completed(futures): f.result()
print("Alarm row size mutations: 4/4 caught.")
