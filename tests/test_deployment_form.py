import json
import re
import sys
from itertools import product
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
# Let ARM evaluate the utcNow-based default at deployment time.
EXCLUDED = {"_triggerStartTime"}
# Controls that exist only to hold the wizard on an invalid selection; they feed no parameter.
HELPERS = {"statusSelectionCheck"}
# Check boxes are missing from the Review + create page; one of these one-choice lists repeats the selection there.
SUMMARY = "statusSummary"
SUMMARY_LABEL = "Selected alarm statuses"
INDIVIDUAL_STATUSES = {"ImportOpen", "ImportOnHold", "ImportClosed"}
ALL_STATUS_REFERENCE = "coalesce(steps('incidentSync').ImportAllStatuses, bool('true'))"
DIRECT_MODE = "equals(steps('incidentSync').IncidentMode, 'Direct')"
NEW_WORKSPACE = "bool(basics('DeployNewWorkspace'))"
IOC_ON = "bool(steps('features').DeployIocEnrichment)"
# Shown only when IOC Enrichment is selected. The fallback is the ARM default.
IOC_INPUTS = {"SocradarIocApiKey": "''", "IocMaxIndicators": "20", "IocRiskScoreThreshold": "0"}
SCOPE_DEFAULTS = {
    "WorkspaceLocation": ("[resourceGroup().location]", "location()", NEW_WORKSPACE),
    "WorkspaceResourceGroup": ("[resourceGroup().name]", "resourceGroup().name", f"not({DIRECT_MODE})"),
}
NAME_EXAMPLES = {
    "WorkspaceName": (
        ("a-01", "a" * 63),
        ("", "abc", "a" * 64, "-abcd", "abcd-", "ab_cd", "ab.cd", "abcd\n"),
    ),
    "WorkspaceResourceGroup": (
        ("", "Prod.east_2-(rg)", "\u00dcretim.\u0661", "\U00010400" * 90),
        ("team.", "a" * 91, "\U00010400" * 91, *(f"a{char}b" for char in " \t\n<>%&\\?/")),
    ),
    "WorkspaceLocation": (("", "northeurope", "eastus2"), ("North Europe", "EastUS", "east-us", "east_us", " eastus", "eastus\n")),
}


def check_helper_visibility(name, expression, step, elements):
    """Use the displayed defaults for unset Open and All, preserving explicit false."""
    defaults = {c["name"]: c["defaultValue"] for c in elements if c["type"] == "Microsoft.Common.CheckBox"}
    statuses = ("ImportOpen", "ImportOnHold", "ImportClosed", "ImportAllStatuses")
    assert set(defaults) == set(statuses), f"{name}: unexpected status controls"
    terms = [f"steps('{step}').{status}" for status in statuses]
    terms[0] = f"coalesce({terms[0]}, bool('true'))"
    terms[-1] = ALL_STATUS_REFERENCE
    assert expression == f"[and({', '.join(f'not({term})' for term in terms)})]", f"{name}: wrong status predicate"

    translated = re.sub(r"steps\('\w+'\)\.(\w+)", lambda m: f"values['{m.group(1)}']", expression[1:-1])
    translated = translated.replace("and(", "_and(").replace("not(", "_not(")
    functions = {
        "__builtins__": {},
        "_and": lambda *args: all(args),
        "_not": lambda value: not value,
        "coalesce": lambda value, fallback: fallback if value is None else value,
        "bool": lambda text: text == "true",
    }
    for state in product((None, True, False), (True, False), (True, False), (None, True, False)):
        values = dict(zip(statuses, state))
        expected = not any(defaults[status] if value is None else value for status, value in values.items())
        assert eval(translated, functions, {"values": values}) == expected, f"{name}: visibility wrong for {values}"


def check_status_summary(step, elements):
    """Exactly one row is visible in every state and it names the statuses that reach ARM."""
    rows = [c for c in elements if c["name"].startswith(SUMMARY)]
    assert len(rows) == 8, f"expected 8 status summary rows, found {len(rows)}"
    for row in rows:
        options = row["constraints"]["allowedValues"]
        assert row["type"] == "Microsoft.Common.DropDown" and row["label"] == SUMMARY_LABEL, f"{row['name']}: wrong control"
        assert len(options) == 1 and options[0]["label"] == row["defaultValue"], f"{row['name']}: must hold one choice"
    helper = next(c for c in elements if c["name"] == "statusSelectionCheck")
    names = {"ImportOpen": "Open", "ImportOnHold": "On hold", "ImportClosed": "Closed"}
    defaults = {c["name"]: c["defaultValue"] for c in elements if c["type"] == "Microsoft.Common.CheckBox"}
    functions = {
        "__builtins__": {}, "_and": lambda *args: all(args), "_not": lambda value: not value,
        "coalesce": lambda value, fallback: fallback if value is None else value, "bool": lambda text: text == "true",
    }
    for state in product((None, True, False), repeat=4):
        values = dict(zip((*names, "ImportAllStatuses"), state))
        shown = []
        for row in [helper, *rows]:
            code = re.sub(r"steps\('" + step + r"'\)\.(\w+)", lambda m: f"values['{m.group(1)}']", row["visible"][1:-1])
            if eval(code.replace("and(", "_and(").replace("not(", "_not("), functions, {"values": values}):
                shown.append(row.get("defaultValue"))
        chosen = {n: defaults[n] if v is None else v for n, v in values.items()}
        expected = "All" if chosen["ImportAllStatuses"] else ", ".join(names[n] for n in names if chosen[n]) or "None"
        assert shown == [expected], f"status summary shows {shown} for {values}, expected {expected}"


def check_integer_bounds(name, parameter, constraints):
    minimum = parameter["minValue"]
    maximum = parameter["maxValue"]
    matches = re.compile(constraints["regex"]).fullmatch
    assert constraints.get("required") is True, f"{name}: number must be required"
    for candidate in range(10 ** len(str(maximum))):
        allowed = minimum <= candidate <= maximum
        assert bool(matches(str(candidate))) == allowed, f"{name}: range differs at {candidate}"
        assert bool(matches(f"0{candidate}")) == allowed, f"{name}: range differs with a leading zero"
    for invalid in ("", "-1", "5.5", "1e2", str(10 ** len(str(maximum))), str(2**31 - 1)):
        assert not matches(invalid), f"{name}: unexpected value {invalid!r}"


def check_parameter(name, parameter, control, reference, output):
    kind = parameter["type"]
    constraints = control.get("constraints", {})
    options = constraints.get("allowedValues", [])
    default = control.get("defaultValue")
    assert control["toolTip"].strip(), f"{name}: missing tooltip"

    if name in NAME_EXAMPLES:
        valid, invalid = NAME_EXAMPLES[name]
        if name == "WorkspaceResourceGroup":
            assert len(constraints["regex"]) <= 80, f"{name}: keep the format check short"
        matches = re.compile(constraints["regex"]).fullmatch
        for value in valid:
            assert matches(value), f"{name}: rejected {value!r}"
        for value in invalid:
            assert not matches(value), f"{name}: accepted {value!r}"

    if "defaultValue" not in parameter:
        assert "defaultValue" not in control, f"{name}: unexpected default"
        assert constraints.get("required") is True, f"{name}: input must be required"

    if constraints.get("required") is True and control["type"] != "Microsoft.Common.DropDown":
        assert constraints.get("validationMessage", "").strip(), f"{name}: missing validation message"

    if name == "ImportAllStatuses":
        assert control["type"] == "Microsoft.Common.CheckBox" and control["label"] == "All" and default is True
        assert kind == "bool" and parameter["defaultValue"] is False, "ARM must keep its Open-only default"
        assert control.get("visible", True) is True, "All must remain visible"
        assert output == f"[{ALL_STATUS_REFERENCE}]", "unset All must reach ARM as true"
        return
    if kind == "bool" and control["type"] == "Microsoft.Common.CheckBox":
        assert default is parameter.get("defaultValue"), f"{name}: checkbox default differs"
        if name in INDIVIDUAL_STATUSES:
            assert control.get("visible") == f"[not({ALL_STATUS_REFERENCE})]", f"{name}: must be hidden when All is selected"
            fallback = str(default).lower()
            reference = f"if({ALL_STATUS_REFERENCE}, bool('false'), coalesce({reference}, bool('{fallback}')))"
        else:
            assert control.get("visible", True) is True, f"{name}: checkbox must remain visible"
        assert output == f"[{reference}]", f"{name}: output binding differs"
        return
    if kind == "bool" or "allowedValues" in parameter:
        assert control["type"] == "Microsoft.Common.DropDown", f"{name}: expected dropdown"
        assert constraints.get("required") is True, f"{name}: selection must be required"
        labels = {option["label"]: option["value"] for option in options}
        assert len(labels) == len(options), f"{name}: duplicate option labels"
        assert default in labels, f"{name}: default is not an option label"
        default = labels[default]
        if kind == "bool":
            assert sorted(labels.values()) == ["false", "true"], f"{name}: expected both bool choices"
            default = default == "true"
            reference = f"bool({reference})"
        else:
            assert list(labels.values()) == parameter["allowedValues"], f"{name}: allowed values differ"
            if name == "IncidentMode":
                assert labels == {"Direct (Microsoft Sentinel only)": "Direct", "Defender compatible": "AlertBacked"}
        if name == "EnableIoCEnrichment":
            assert control["label"] == "Extract entities"
            assert "Contributor" in control["defaultValue"], f"{name}: the Review + create page must show that Import gets Contributor"
    else:
        assert not options, f"{name}: unexpected allowed values"
        expected_type = {
            "int": "Microsoft.Common.TextBox",
            "securestring": "Microsoft.Common.PasswordBox",
            "string": "Microsoft.Common.TextBox",
        }[kind]
        assert control["type"] == expected_type, f"{name}: expected {expected_type}"
        if name in SCOPE_DEFAULTS:
            arm_default, fallback, guard = SCOPE_DEFAULTS[name]
            assert "defaultValue" not in control, f"{name}: placeholder must not be a default value"
            assert control.get("placeholder", "").strip(), f"{name}: missing scope placeholder"
            assert constraints.get("required") is False, f"{name}: input must be optional"
            default = arm_default
            reference = f"if(or({guard}, empty({reference})), {fallback}, {reference})"
        if kind == "int":
            check_integer_bounds(name, parameter, constraints)
            assert constraints["regex"] and re.fullmatch(constraints["regex"], default), f"{name}: default fails validation"
            default = int(default)
            reference = f"int({reference})"

    if name == "SocradarIocApiKey":
        assert "defaultValue" not in control and constraints.get("required") is False, f"{name}: the separate key is optional"
        default = ""

    assert type(default) is type(parameter.get("defaultValue")), f"{name}: default type differs"
    assert default == parameter.get("defaultValue"), f"{name}: default differs"

    if name == "ImportTimeZone":
        hour = "steps('schedule').ImportDailyHour"
        daily = f"and(not(equals({hour}, 'Keep')), not(equals({hour}, 'Off')))"
        assert control["visible"] == f"[{daily}]", f"{name}: visibility condition differs"
        reference = f"if({daily}, {reference}, '{parameter['defaultValue']}')"
    elif name == "WorkspaceResourceGroup":
        assert control["visible"] == f"[{DIRECT_MODE}]", f"{name}: must be visible only in Direct mode"
    elif name == "WorkspaceLocation":
        assert control["visible"] == f"[not({NEW_WORKSPACE})]", f"{name}: must be hidden when creating a workspace"
    elif name in IOC_INPUTS:
        assert control["visible"] == f"[{IOC_ON}]", f"{name}: must be visible only with IOC Enrichment"
        reference = f"if({IOC_ON}, {reference}, {IOC_INPUTS[name]})"
    else:
        assert control.get("visible", True) is True, f"{name}: input must be visible"
    assert output == f"[{reference}]", f"{name}: output binding differs"


def check_scope_outputs(outputs):
    variables = {
        DIRECT_MODE: "direct",
        NEW_WORKSPACE: "new",
        "steps('incidentSync').WorkspaceResourceGroup": "workspace_group",
        "basics('WorkspaceLocation')": "workspace_region",
        "resourceGroup().name": "'deployment-rg'",
        "location()": "'northeurope'",
    }
    # Bind only the scope expressions already checked for exact syntax in check_parameter.
    for name in SCOPE_DEFAULTS:
        expression = outputs[name][1:-1]
        for reference, variable in variables.items():
            expression = expression.replace(reference, variable)
        expression = expression.replace("if(", "pick(").replace("or(", "either(").replace("not(", "negate(")
        functions = {"__builtins__": {}, "pick": lambda pick_first, first, second: first if pick_first else second,
                     "either": lambda first, second: first or second, "negate": lambda value: not value,
                     "empty": lambda value: value in (None, "")}
        if name == "WorkspaceResourceGroup":
            for direct in (False, True):
                for workspace_group in ("", "autofilled-rg"):
                    expected = workspace_group if direct and workspace_group else "deployment-rg"
                    assert eval(expression, functions, dict(direct=direct, workspace_group=workspace_group)) == expected
        else:
            for new in (False, True):
                for workspace_region in ("", "eastus2"):
                    expected = workspace_region if not new and workspace_region else "northeurope"
                    assert eval(expression, functions, dict(new=new, workspace_region=workspace_region)) == expected


def check_form(template, form):
    parameters = template["parameters"]
    definition = form["parameters"]
    assert definition.get("config", {}).get("isWizard") is True, "config.isWizard must be true"
    outputs = definition["outputs"]
    assert EXCLUDED <= parameters.keys(), "excluded parameter missing from template"
    assert not (EXCLUDED & outputs.keys()), "internal parameter exposed in outputs"
    expected = parameters.keys() - EXCLUDED
    missing = expected - outputs.keys()
    extra = outputs.keys() - expected
    assert not (missing or extra), f"missing outputs: {sorted(missing)}, unexpected outputs: {sorted(extra)}"

    controls = {}
    steps = [("basics", definition["basics"])]
    steps.extend((step["name"], step["elements"]) for step in definition["steps"])
    for step, elements in steps:
        if step == "incidentSync":
            names = [c["name"] for c in elements]
            assert names[names.index("IncidentMode") + 1] == "WorkspaceResourceGroup", "workspace group must follow Incident mode"
            note = next(c for c in elements if c["name"] == "alertBackedWorkspaceGroupInfo")
            assert (note["type"], note["visible"], note["options"]["text"]) == (
                "Microsoft.Common.InfoBox", "[equals(steps('incidentSync').IncidentMode, 'AlertBacked')]",
                "The workspace must be in the resource group you deploy into.",
            )
            status_names = INDIVIDUAL_STATUSES | {"ImportAllStatuses"}
            assert [c["name"] for c in elements if c["name"] in status_names] == [
                "ImportOpen", "ImportOnHold", "ImportClosed", "ImportAllStatuses",
            ], "status checkbox order differs"
            check_status_summary(step, elements)
        for control in elements:
            if control["name"].startswith(SUMMARY):
                continue
            if control["type"] in ("Microsoft.Common.InfoBox", "Microsoft.Common.TextBlock"):
                continue
            name = control["name"]
            if name in HELPERS:
                assert control["constraints"]["required"] is True and control["constraints"]["regex"] == "^$" and control["constraints"]["validationMessage"].strip(), f"{name}: helper must always fail while visible"
                # With an empty box the portal shows "The value must not be empty." instead of our message.
                assert control.get("defaultValue") and not re.fullmatch(control["constraints"]["regex"], control["defaultValue"]), f"{name}: an empty box hides the validation message"
                assert control["label"] == SUMMARY_LABEL, f"{name}: label differs from the summary rows"
                check_helper_visibility(name, control["visible"], step, elements)
                continue
            assert name not in controls, f"{name}: duplicate input control"
            reference = f"basics('{name}')" if step == "basics" else f"steps('{step}').{name}"
            controls[name] = (control, reference)
    assert controls.keys() == expected, "input controls differ from exposed parameters"
    for name in sorted(expected):
        control, reference = controls[name]
        check_parameter(name, parameters[name], control, reference, outputs[name])
    check_scope_outputs(outputs)

    return len(expected)


if __name__ == "__main__":
    form_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "createUiDefinition.json"
    template = json.loads((ROOT / "azuredeploy.json").read_text(encoding="ascii"))
    form = json.loads(form_path.read_text(encoding="ascii"))
    try:
        count = check_form(template, form)
    except AssertionError as error:
        sys.exit(f"FAIL: deployment form parity: {error}")
    print(f"PASS: deployment form matches {count} ARM parameters, excluding {', '.join(sorted(EXCLUDED))}")
