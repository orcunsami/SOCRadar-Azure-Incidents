#!/usr/bin/env python3
"""Break the indicator query in a copy; test_ioc_query_size.py must fail each time."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ("azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json")
CASES = [
    ("limit raised", "),933336),outputs(", "),4000000),outputs("),
    ("every alarm cut", "),933336),outputs(", "),40),outputs("),
    ("non-Latin text cut too late", ",600000,230000)", ",600000,600000)"),
    ("short cut too long", ",600000,230000)", ",600000,240000)"),
    ("first cut not measured", "600000))),933336)", "600000))),1200000)"),
    ("only spaces end a word", r"<>,;|\\\\]*#cut#", "]*#cut#"),
    ("line break kept", r"'\\n', ' '", r"'\\n', '\\n'"),
    ("backslash pair not read first", r"'\\\\', ' '", r"'\\\\', '\\\\'"),
    ("plain text content read as JSON", "string(createArray(coalesce(", "string(coalesce(coalesce("),
    ("non-Latin text cut away", ",600000,230000)", ",600000,100)"),
    ("cut word kept", r""" | extend raw = replace_regex(raw, @'[^\\s\"<>,;|\\\\]*#cut#$', '')""", ""),
]

missed = 0
for label, old, new in CASES:
    for broken in TEMPLATES:
        with tempfile.TemporaryDirectory() as folder:
            for path in TEMPLATES:
                text = (ROOT / path).read_text(encoding="ascii")
                if path == broken:
                    assert text.count(old) == 3, f"{label}: expected three queries, found {text.count(old)}"
                    text = text.replace(old, new)
                target = Path(folder) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="ascii")
            run = subprocess.run([sys.executable, str(ROOT / "tests/test_ioc_query_size.py")], capture_output=True,
                                 text=True, env=dict(os.environ, IOC_QUERY_REPO=folder))
            caught = run.returncode == 1 and "CHECK FAILED" in run.stdout
            missed += not caught
            print(f"{'caught' if caught else 'MISSED'}  {label} in {broken}")
print(f"{len(CASES) * len(TEMPLATES)} mutation(s) run")
sys.exit(f"{missed} mutation(s) missed" if missed else 0)
