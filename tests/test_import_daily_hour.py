"""Exercise recurrence and the alarm cap in both Import templates."""

import ast
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMPORT_TEMPLATES = (
    ("azuredeploy.json", "[variables('ImportPlaybookName')]"),
    ("Playbooks/SOCRadar-Alarm-Import/azuredeploy.json", "[parameters('PlaybookName')]"),
)
START = "2026-01-01T23:49:12.123Z"


def evaluate(expression, parameters):
    """Evaluate the small set of ARM functions used by the recurrence."""
    functions = {
        "equals": lambda left, right: left == right,
        "parameters": parameters.__getitem__,
        "createObject": lambda *args: dict(zip(args[::2], args[1::2], strict=True)),
        "createArray": lambda *args: list(args),
        "add": lambda left, right: left + right,
        "div": lambda left, right: left // right,
        "int": int,
    }

    def visit(node):
        if isinstance(node, ast.Constant):
            return node.value
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            raise ValueError("unexpected ARM expression")
        name = node.func.id
        if name == "arm_if":
            condition, then, otherwise = node.args
            return visit(then if visit(condition) else otherwise)
        return functions[name](*(visit(arg) for arg in node.args))

    return visit(ast.parse(expression[1:-1].replace("if(", "arm_if("), mode="eval").body)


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
            self.assertEqual(hour["defaultValue"], "Off")
            self.assertEqual(hour["allowedValues"], ["Off", *map(str, range(24))])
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
