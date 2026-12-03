"""Exercise recurrence and the alarm cap in both Import templates."""

import ast
from functools import cmp_to_key, reduce
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMPORT_TEMPLATES = (
    ("azuredeploy.json", "[variables('ImportPlaybookName')]"),
    ("Playbooks/SOCRadar-Alarm-Import/azuredeploy.json", "[parameters('PlaybookName')]"),
)
START = "2026-01-01T23:49:12.123Z"


def sort_values(values, comes_before):
    def compare(left, right):
        if comes_before(left, right):
            return -1
        if comes_before(right, left):
            return 1
        return 0

    return sorted(values, key=cmp_to_key(compare))


def evaluate(expression, parameters, extra_functions=None):
    """Evaluate the ARM expressions for the schedule and alarm cap."""
    functions = {
        "and": lambda *args: all(args),
        "not": lambda value: not value,
        "true": lambda: True,
        "equals": lambda left, right: left == right,
        "parameters": parameters.__getitem__,
        "variables": lambda name: name,
        "reference": lambda name, *args: parameters["ExistingWorkflow"] if name == "workflow" else
        {"outputs": {"recurrence": {"value": parameters["ExistingRecurrence"]}}},
        "createObject": lambda *args: dict(zip(args[::2], args[1::2], strict=True)),
        "createArray": lambda *args: list(args),
        "coalesce": lambda *args: next((arg for arg in args if arg is not None), None),
        "tryGet": lambda value, key: (value or {}).get(key),
        "array": lambda value: value if isinstance(value, list) else [value],
        "empty": lambda value: not value,
        "length": len,
        "json": json.loads,
        "range": lambda start, count: list(range(start, start + count)),
        "contains": lambda container, value: value in container,
        "intersection": lambda left, right: sorted(set(left).intersection(right)),
        "first": lambda array: array[0],
        "sort": sort_values,
        "reduce": lambda values, initial, combine: reduce(combine, values, initial),
        "union": lambda first, later: first | later,
        "add": lambda left, right: left + right,
        "sub": lambda left, right: left - right,
        "div": lambda left, right: left // right,
        "less": lambda left, right: left < right,
        "greaterOrEquals": lambda left, right: left >= right,
        "int": int,
        "max": max,
        "concat": lambda *parts: "".join(map(str, parts)),
    }
    functions.update(extra_functions or {})

    def visit(node, bindings):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Attribute):
            return visit(node.value, bindings)[node.attr]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -visit(node.operand, bindings)
        if not isinstance(node, ast.Call):
            raise ValueError("unexpected ARM expression")
        name = ast.unparse(node.func)
        if name == "arm_if":
            condition, then, otherwise = node.args
            return visit(then if visit(condition, bindings) else otherwise, bindings)
        if name == "arm_lambda":
            *names, body = node.args
            return lambda *values: visit(body, bindings | dict(zip((arg.value for arg in names), values, strict=True)))
        if name == "lambdaVariables":
            return bindings[node.args[0].value]
        return functions[name](*(visit(arg, bindings) for arg in node.args))

    body = expression[1:-1]
    for keyword in ("if", "lambda", "and", "not"):
        body = body.replace(f"{keyword}(", f"arm_{keyword}(")
    functions["arm_and"] = functions.pop("and")
    functions["arm_not"] = functions.pop("not")
    return visit(ast.parse(body, mode="eval").body, {})


def workflow_properties(template, workflow_name):
    return next(
        resource for resource in template["resources"]
        if resource["type"] == "Microsoft.Logic/workflows"
        and resource["name"] == workflow_name
    )["properties"]


def recurrence(template, workflow_name):
    return workflow_properties(template, workflow_name)["definition"]["triggers"]["Recurrence"]["recurrence"]


class ImportDailyHourTests(unittest.TestCase):
    def test_off_and_daily_hours(self):
        for path, workflow in IMPORT_TEMPLATES:
            template = json.loads((ROOT / path).read_text())
            params = template["parameters"]
            hour = params["ImportDailyHour"]
            self.assertEqual(hour["defaultValue"], "Keep")
            self.assertEqual(hour["allowedValues"], ["Keep", "Off", *map(str, range(24))])
            self.assertEqual(params["ImportTimeZone"]["defaultValue"], "GMT Standard Time")
            expression = recurrence(template, workflow)
            for setting in ("Off", "12", "0"):
                with self.subTest(template=path, hour=setting):
                    actual = evaluate(expression, {
                        "ImportDailyHour": setting,
                        "ImportTimeZone": "Turkey Standard Time",
                        "PollingIntervalMinutes": 17,
                        "_triggerStartTime": START,
                    })
                    if setting == "Off":
                        self.assertEqual(actual, {"frequency": "Minute", "interval": 17, "startTime": START})
                    else:
                        self.assertEqual(actual, {
                            "frequency": "Day", "interval": 1, "startTime": "2020-01-01T00:00:00",
                            "timeZone": "Turkey Standard Time",
                            "schedule": {"hours": [int(setting)], "minutes": list(range(0, 60, 5))},
                        })

    def test_cap_follows_import_cadence(self):
        for path, workflow in IMPORT_TEMPLATES:
            template = json.loads((ROOT / path).read_text())
            expression = workflow_properties(template, workflow)["parameters"]["AlertBackedMaxNewPerRun"]["value"]
            for polling, off_cap in ((1, 4), (5, 16), (60, 48)):
                for hour, expected in (("Off", off_cap), ("12", 16)):
                    with self.subTest(template=path, polling=polling, hour=hour):
                        self.assertEqual(evaluate(expression, {
                            "ImportDailyHour": hour, "PollingIntervalMinutes": polling,
                        }), expected)

    def test_keep_preserves_only_supported_daily_schedules(self):
        daily = {
            "frequency": "Day", "interval": 1, "timeZone": "Turkey Standard Time",
            "startTime": "2020-01-01T00:00:00", "schedule": {"hours": [14], "minutes": [25, 10, 55]},
        }
        implicit_minutes = dict(daily, startTime="2020-01-01T08:30:00", schedule={"hours": [8]})
        empty_minutes = dict(implicit_minutes, schedule={"hours": [8], "minutes": []})
        hour_only = {"frequency": "Day", "interval": 1, "schedule": {"hours": [8]}}
        slots_without_start = dict(hour_only, schedule={"hours": [8], "minutes": [30, 45]})
        hour24 = {"frequency": "Hour", "interval": 24, "startTime": "2025-03-04T09:17:00Z"}
        for path, workflow in IMPORT_TEMPLATES:
            template = json.loads((ROOT / path).read_text())
            reader = next(resource for resource in template["resources"]
                          if resource["name"] == "[variables('ImportScheduleReaderName')]")
            self.assertNotIn("languageVersion", template)
            self.assertEqual(reader["condition"], "[equals(parameters('ImportDailyHour'), 'Keep')]")
            self.assertEqual(reader["properties"]["expressionEvaluationOptions"], {"scope": "inner"})
            nested = reader["properties"]["template"]
            self.assertEqual(nested["languageVersion"], "2.0")
            existing = nested["resources"]["workflow"]
            self.assertIs(existing["existing"], True)
            self.assertEqual(existing["@options"], {"nullIfNotFound": []})
            read = nested["functions"][0]["members"]["keep"]["output"]["value"]
            output = nested["outputs"]["recurrence"]["value"]
            props = workflow_properties(template, workflow)
            cap = props["parameters"]["AlertBackedMaxNewPerRun"]["value"]
            initial = props["parameters"]["InitialLookbackMinutes"]["value"]
            fallback = {"frequency": "Minute", "interval": 60, "startTime": START}
            cases = (
                (daily, daily, 16),
                (implicit_minutes, implicit_minutes, 16),
                (empty_minutes, empty_minutes, 16),
                (hour_only, hour_only, 16),
                (slots_without_start, slots_without_start, 16),
                (hour24, hour24, 16),
                (dict(hour24, interval=12), fallback, 48),
                (dict(hour24, schedule={"hours": [8]}), fallback, 48),
                (None, fallback, 48),
                ({}, fallback, 48),
                ({"frequency": "Minute", "interval": 17}, fallback, 48),
                (dict(daily, frequency="Week"), fallback, 48),
                (dict(daily, interval=2), fallback, 48),
                (dict(daily, schedule={"hours": [14, 15], "minutes": [10]}), fallback, 48),
                (dict(daily, schedule={"hours": [14], "minutes": [10, 12]}), fallback, 48),
                (dict(daily, schedule={"hours": [14], "minutes": [10, 10]}), fallback, 48),
            )
            for current, desired, limit in cases:
                with self.subTest(template=path, current=current):
                    resource = None if current is None else {"properties": {"definition": {"triggers": {
                        "Recurrence": {"recurrence": current},
                    }}}}
                    kept = evaluate(output, {"ExistingWorkflow": resource}, {
                        "schedule.keep": lambda recurrence: evaluate(read, {"recurrence": recurrence}),
                    })
                    values = {"ImportDailyHour": "Keep", "ImportTimeZone": "GMT Standard Time",
                              "PollingIntervalMinutes": 60, "_triggerStartTime": START,
                              "ExistingRecurrence": kept, "InitialLookbackMinutes": 600}
                    self.assertEqual(evaluate(recurrence(template, workflow), values), desired)
                    self.assertEqual(evaluate(cap, values), limit)
                    expected = 600 if desired == fallback else 1515
                    self.assertEqual(evaluate(initial, values), expected)
                    self.assertEqual(evaluate(initial, dict(values, InitialLookbackMinutes=2300)), 2300)
                    if "initialLookback" in template["outputs"]:
                        self.assertEqual(evaluate(template["outputs"]["initialLookback"]["value"], values), f"{expected} minutes")

    def test_sync_keeps_its_minute_recurrence(self):
        paths = (
            ("azuredeploy.json", "[variables('SyncPlaybookName')]"),
            ("Playbooks/SOCRadar-Alarm-Sync/azuredeploy.json", "[parameters('PlaybookName')]"),
        )
        for path, workflow in paths:
            with self.subTest(template=path):
                template = json.loads((ROOT / path).read_text())
                self.assertEqual(recurrence(template, workflow), {
                    "frequency": "Minute",
                    "interval": "[parameters('PollingIntervalMinutes')]",
                    "startTime": "[parameters('_triggerStartTime')]",
                })


if __name__ == "__main__":
    unittest.main()
