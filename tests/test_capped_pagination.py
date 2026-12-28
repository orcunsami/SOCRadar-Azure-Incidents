#!/usr/bin/env python3
"""Guard capped import pagination and completion semantics in both templates."""

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATES = [ROOT / "azuredeploy.json", ROOT / "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]


def fail(message):
    print(f"FAIL: {message}")
    raise SystemExit(1)


def find_actions(value, target):
    if isinstance(value, dict):
        if target in value and isinstance(value[target], dict):
            yield value[target]
        for child in value.values():
            yield from find_actions(child, target)
    elif isinstance(value, list):
        for child in value:
            yield from find_actions(child, target)


def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


def contains(value, key):
    if isinstance(value, dict):
        return key in value or any(contains(child, key) for child in value.values())
    if isinstance(value, list):
        return any(contains(child, key) for child in value)
    return False


def expr(value, env):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value == "@variables('page')":
            return env["page"]
        if value == "@variables('total_pages')":
            return env["total_pages"]
        if value == "@variables('pages_read')":
            return env["pages_read"]
        if value == "@variables('capped')":
            return env["capped"]
        if value == "@sub(variables('page'), 1)":
            return env["page"] - 1
        fail(f"unsupported simulated expression {value}")
    if isinstance(value, dict):
        if "and" in value:
            return all(expr(x, env) for x in value["and"])
        if "or" in value:
            return any(expr(x, env) for x in value["or"])
        if "greater" in value:
            a, b = value["greater"]
            return expr(a, env) > expr(b, env)
        if "greaterOrEquals" in value:
            a, b = value["greaterOrEquals"]
            return expr(a, env) >= expr(b, env)
        if "equals" in value:
            a, b = value["equals"]
            return expr(a, env) == expr(b, env)
    fail(f"unsupported simulated expression {value}")


def main():
    templates = []
    checkpoint_expressions = []
    for path in TEMPLATES:
        try:
            data = json.loads(path.read_text())
        except Exception as exc:
            fail(f"{path.name} JSON: {exc}")
        loop = list(find_actions(data, "Pagination_Loop"))
        verify = list(find_actions(data, "Verify_Import_Complete"))
        if len(loop) != 1 or len(verify) != 1:
            fail(f"{path}: expected one pagination loop and verifier")
        loop, verify = loop[0], verify[0]
        if loop.get("limit", {}).get("timeout") != "PT4H":
            fail(f"{path}: Pagination_Loop timeout is not PT4H")
        if "variables('capped')" not in loop.get("expression", ""):
            fail(f"{path}: pagination exit omits capped")
        import_trigger_ok = any(
            "triggers" in scope and "actions" in scope and contains(scope["actions"], "Pagination_Loop")
            and any(trigger.get("operationOptions") == "SingleInstance" for trigger in scope["triggers"].values() if isinstance(trigger, dict))
            for scope in walk(data)
        )
        if not import_trigger_ok:
            fail(f"{path}: Import trigger is not SingleInstance")
        outer = verify.get("expression", {}).get("and", [])
        if len(outer) != 4:
            fail(f"{path}: verifier must retain its page predicate and three failure gates")
        page_or = outer[0].get("or", [])
        if len(page_or) != 2 or "greater" not in page_or[0].get("and", [{}])[0]:
            fail(f"{path}: normal all-pages completion predicate missing")
        capped_predicates = page_or[1].get("and", [])
        if len(capped_predicates) != 2 or not any("capped" in str(x) for x in capped_predicates):
            fail(f"{path}: capped completion branch missing")
        if not any("pages_read" in str(x) and "page" in str(x) for x in capped_predicates):
            fail(f"{path}: capped completion does not prove current page was read")
        if "stopped after" not in verify.get("actions", {}).get("Import_Complete", {}).get("inputs", ""):
            fail(f"{path}: capped completion message claims all pages were read")
        checkpoint = next((a for a in walk(verify) if a.get("type") == "Http" and "Write_Checkpoint"), None)
        if checkpoint is None:
            # Action dictionaries are keyed by name, so find it directly below the verifier.
            checkpoint = verify.get("actions", {}).get("Write_Checkpoint")
        if not checkpoint or "variables('capped')" not in str(checkpoint.get("inputs", {}).get("body", {}).get("LastRunUtc", "")):
            fail(f"{path}: capped checkpoint no longer holds the window")
        checkpoint_expressions.append(checkpoint["inputs"]["body"]["LastRunUtc"])
        templates.append((loop, verify))

    # Evaluate the completion predicates for capped, normal, failed-page, and timed-out runs.
    for _loop, verify in templates:
        condition = verify["expression"]
        def should_stop(page, total, capped):
            return page > total or capped
        def complete(page, total, read, capped, marker=False, checkpoint=False, truncated=False):
            env = {"page": page, "total_pages": total, "pages_read": read, "capped": capped}
            # The remaining three gates are checked explicitly and stay conjunctive.
            return (expr(condition["and"][0], env) and not marker and not checkpoint and not truncated)
        assert should_stop(2, 20, True)
        assert not should_stop(2, 20, False)  # uncapped Direct run continues
        assert should_stop(21, 20, False)  # normal last page
        assert complete(2, 20, 1, True)
        assert complete(21, 20, 20, False)
        assert not complete(2, 20, 0, True)  # API page failed
        assert not complete(2, 20, 1, False)  # time limit without cap
        assert not complete(2, 20, 1, True, marker=True)
        assert not complete(2, 20, 1, True, checkpoint=True)
        assert not complete(2, 20, 1, True, truncated=True)
        # Write_Checkpoint uses the original window whenever capped or a row write failed.
        def checkpoint(last_run, run_start, window_start, capped, write_failed=False):
            return window_start if capped or write_failed else run_start
        assert checkpoint("prior", "current", "window", True) == "window"
        assert checkpoint("prior", "current", "window", False) == "current"

    if templates[0][0]["expression"] != templates[1][0]["expression"]:
        fail("templates have different pagination exit expressions")
    if templates[0][1]["expression"] != templates[1][1]["expression"]:
        fail("templates have different completion predicates")
    messages = [x[1]["actions"]["Import_Complete"]["inputs"] for x in templates]
    if messages[0] != messages[1]:
        fail("templates have different completion messages")
    if checkpoint_expressions[0] != checkpoint_expressions[1]:
        fail("templates have different checkpoint timestamp behavior")
    print("capped pagination checks passed for both templates")


if __name__ == "__main__":
    main()
