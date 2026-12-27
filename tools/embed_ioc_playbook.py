"""Keep the IOC Enrichment playbook inside azuredeploy.json equal to its own template.

python3 tools/embed_ioc_playbook.py          copy the playbook into azuredeploy.json
python3 tools/embed_ioc_playbook.py --check  fail if the two differ
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "azuredeploy.json"
PLAYBOOK = ROOT / "Playbooks" / "SOCRadar-IOC-Enrichment" / "azuredeploy.json"
NAME = '"name": "deploy-ioc-enrichment"'
INDENT = 16


def locate(text):
    assert text.count(NAME) == 1, f"expected one {NAME}"
    start = text.index("{", text.index('"template":', text.index(NAME)))
    value, end = json.JSONDecoder().raw_decode(text, start)
    return start, end, value


def main():
    text = MAIN.read_text(encoding="utf-8")
    source = json.loads(PLAYBOOK.read_text(encoding="utf-8"))
    start, end, embedded = locate(text)
    if "--check" in sys.argv:
        if embedded != source:
            sys.exit("FAIL: azuredeploy.json carries a different IOC Enrichment playbook. Run tools/embed_ioc_playbook.py")
        print("PASS: the embedded IOC Enrichment playbook equals its own template")
        return
    block = json.dumps(source, indent=4).replace("\n", "\n" + " " * INDENT)
    MAIN.write_text(text[:start] + block + text[end:], encoding="utf-8")
    print("embedded")


if __name__ == "__main__":
    main()
