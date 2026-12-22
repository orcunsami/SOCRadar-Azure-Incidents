import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
# Let ARM evaluate the utcNow-based default at deployment time.
EXCLUDED = {"_triggerStartTime", "ImportAllStatuses"}
# Controls that exist only to hold the wizard on an invalid selection; they feed no parameter.
HELPERS = {"statusSelectionCheck", "severitySelectionCheck"}
SCOPE_DEFAULTS = {
    "WorkspaceLocation": ("[resourceGroup().location]", "location()"),
    "WorkspaceResourceGroup": ("[resourceGroup().name]", "resourceGroup().name"),
}
NAME_EXAMPLES = {
    "WorkspaceName": (
        ("a-01", "a" * 63),
        ("", "abc", "a" * 64, "-abcd", "abcd-", "ab_cd", "ab.cd", "abcd\n"),
    ),
    "WorkspaceResourceGroup": (
        ("", "a", "a" * 90, "Prod.east_2-(rg)", "\u00dcretim.\u0661", "rg\U00010400\U0001d7d8", "\U00010400" * 90),
        (".", "team.", "a" * 91, "sp ace", "bad/name", "team\n", "name\u00b2", "e\u0301", "rg\U0001f600", "\U00010400" * 91),
    ),
}


def utf16_units(value):
    # A JavaScript RegExp without the Unicode flag sees supplementary characters as pairs.
    data = value.encode("utf-16-le")
    return "".join(chr(int.from_bytes(data[i:i + 2], "little")) for i in range(0, len(data), 2))


def check_helper_visibility(name, expression, step, elements):
    """The blocker is visible exactly when none of its checkboxes is selected, in valid createUiDefinition syntax."""
    assert re.fullmatch(r"\[and\((not\(steps\('\w+'\)\.\w+\)(, )?)+\)\]", expression), f"{name}: visible must be [and(not(A), not(B), ...)] with comma-separated arguments: {expression}"
    stripped = re.sub(r"'[^']*'", "", expression)
    assert not re.search(r"\b(and|or)\b(?!\()", stripped), f"{name}: bare and/or operator, createUiDefinition has only and(...)/or(...) functions"
    refs = re.findall(r"steps\('(\w+)'\)\.(\w+)", expression)
    boxes = {c["name"] for c in elements if c["type"] == "Microsoft.Common.CheckBox"}
    group = {r[1] for r in refs}
    expected_group = {"statusSelectionCheck": {"ImportOpen", "ImportOnHold", "ImportClosed"},
                      "severitySelectionCheck": {"ImportCritical", "ImportHigh", "ImportMedium", "ImportLow", "ImportInfo"}}[name]
    assert {r[0] for r in refs} == {step} and group <= boxes and group == expected_group, f"{name}: must watch exactly {sorted(expected_group)}, found {sorted(group)}"
    for state in range(2 ** len(group)):
        values = {n: bool(state >> i & 1) for i, n in enumerate(sorted(group))}
        visible = all(not v for v in values.values())
        evaluated = eval(re.sub(r"steps\('\w+'\)\.(\w+)", lambda m: f"values['{m.group(1)}']", expression[1:-1]).replace("and(", "_and(").replace("not(", "_not("),
                         {"_and": lambda *a: all(a), "_not": lambda v: not v, "values": values})
        assert evaluated == visible, f"{name}: visibility wrong for {values}"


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
        matches = re.compile(constraints["regex"]).fullmatch
        for value in valid:
            assert matches(utf16_units(value)), f"{name}: rejected {value!r}"
        for value in invalid:
            assert not matches(utf16_units(value)), f"{name}: accepted {value!r}"

    if "defaultValue" not in parameter:
        assert "defaultValue" not in control, f"{name}: unexpected default"
        assert constraints.get("required") is True, f"{name}: input must be required"

    if constraints.get("required") is True and control["type"] != "Microsoft.Common.DropDown":
        assert constraints.get("validationMessage", "").strip(), f"{name}: missing validation message"

    if kind == "bool" and control["type"] == "Microsoft.Common.CheckBox":
        assert default is parameter.get("defaultValue"), f"{name}: checkbox default differs"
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
    else:
        assert not options, f"{name}: unexpected allowed values"
        expected_type = {
            "int": "Microsoft.Common.TextBox",
            "securestring": "Microsoft.Common.PasswordBox",
            "string": "Microsoft.Common.TextBox",
        }[kind]
        assert control["type"] == expected_type, f"{name}: expected {expected_type}"
        if name in SCOPE_DEFAULTS:
            arm_default, fallback = SCOPE_DEFAULTS[name]
            assert "defaultValue" not in control, f"{name}: placeholder must not be a default value"
            assert control.get("placeholder", "").strip(), f"{name}: missing scope placeholder"
            assert constraints.get("required") is False, f"{name}: input must be optional"
            default = arm_default
            reference = f"if(empty({reference}), {fallback}, {reference})"
        if kind == "int":
            check_integer_bounds(name, parameter, constraints)
            assert constraints["regex"] and re.fullmatch(constraints["regex"], default), f"{name}: default fails validation"
            default = int(default)
            reference = f"int({reference})"

    assert type(default) is type(parameter.get("defaultValue")), f"{name}: default type differs"
    assert default == parameter.get("defaultValue"), f"{name}: default differs"

    if name == "ImportTimeZone":
        hour = "steps('schedule').ImportDailyHour"
        daily = f"and(not(equals({hour}, 'Keep')), not(equals({hour}, 'Off')))"
        assert control["visible"] == f"[{daily}]", f"{name}: visibility condition differs"
        reference = f"if({daily}, {reference}, '{parameter['defaultValue']}')"
    else:
        assert control.get("visible", True) is True, f"{name}: input must be visible"
    assert output == f"[{reference}]", f"{name}: output binding differs"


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
        for control in elements:
            if control["type"] in ("Microsoft.Common.InfoBox", "Microsoft.Common.TextBlock"):
                continue
            name = control["name"]
            if name in HELPERS:
                assert control["constraints"]["required"] is True and control["constraints"]["regex"] == "^$" and control["constraints"]["validationMessage"].strip(), f"{name}: helper must always fail while visible"
                check_helper_visibility(name, control["visible"], step, elements)
                continue
            assert name not in controls, f"{name}: duplicate input control"
            reference = f"basics('{name}')" if step == "basics" else f"steps('{step}').{name}"
            controls[name] = (control, reference)
    assert controls.keys() == expected, "input controls differ from exposed parameters"
    for name in sorted(expected):
        control, reference = controls[name]
        check_parameter(name, parameters[name], control, reference, outputs[name])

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
