#!/usr/bin/env python3
"""Prove capped pagination checks catch the requested regressions in a shared clone."""

import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]
CHECKER = "tests/test_capped_pagination.py"


def run_checker(repo):
    return subprocess.run([sys.executable, CHECKER], cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def main():
    with tempfile.TemporaryDirectory(prefix="capped-pagination-mutation-") as temp:
        clone = pathlib.Path(temp) / "repo"
        subprocess.run(["git", "clone", "--shared", "--quiet", str(ROOT), str(clone)], check=True)
        for path in FILES:
            shutil.copy2(ROOT / path, clone / path)
        shutil.copy2(ROOT / CHECKER, clone / CHECKER)

        # The unmodified checker must pass before any mutation.
        result = run_checker(clone)
        if result.returncode:
            print(result.stdout)
            raise SystemExit("capped pagination checker failed before mutations")

        mutations = []
        for path in FILES:
            mutations += [
                (path, '"timeout": "PT4H"', '"timeout": "PT30M"', "timeout"),
                (path, '"operationOptions": "SingleInstance"', '"operationOptions": "MultipleInstances"', "single instance"),
            ]
        mutations += [
            (FILES[0], "@or(greater(variables('page'), variables('total_pages')), variables('capped'))", "@greater(variables('page'), variables('total_pages'))", "capped exit"),
            (FILES[0], '"equals": [\n                                                            "@variables(\'capped\')",\n                                                            true\n                                                        ]', '"equals": [\n                                                            "@variables(\'capped\')",\n                                                            false\n                                                        ]', "capped verifier"),
            (FILES[0], '"@variables(\'pages_read\')",\n                                                            "@sub(variables(\'page\'), 1)"', '"@variables(\'pages_read\')",\n                                                            "@variables(\'page\')"', "read page equality"),
            (FILES[0], "if(or(variables('capped'), variables('alarm_write_failed'))", "if(variables('alarm_write_failed')", "checkpoint hold"),
        ]
        for path, before, after, label in mutations:
            target = clone / path
            original = target.read_text()
            if before not in original:
                raise SystemExit(f"mutation target missing: {label}")
            target.write_text(original.replace(before, after, 1))
            result = run_checker(clone)
            target.write_text(original)
            if result.returncode == 0:
                raise SystemExit(f"checker missed mutation: {label}")
            print(f"caught {label}")
    print(f"caught all {len(mutations)} capped pagination mutations")


if __name__ == "__main__":
    main()
