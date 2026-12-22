#!/usr/bin/env python3
"""Import filters: status and severity selection reaches the SOCRadar call, and a filter the API ignores fails the run.

The ARM variables that build the query and the allowed lists, and the Logic App expressions that
gate and guard each page, are read from both templates and evaluated here for every status
combination, every severity combination and the legacy ImportAllStatuses switch. Nothing is
re-implemented from the README: a reference model is written once below and compared.

Run:  python3 tests/test_import_filters.py
"""
import ast
import itertools
import json
import os
import re
import sys

REPO = os.environ.get("FILTERS_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"root": "azuredeploy.json", "import": "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"}
ON_HOLD = ["INVESTIGATING", "PENDING_INFO", "LEGAL_REVIEW", "VENDOR_ASSESSMENT"]
CLOSED = ["RESOLVED", "FALSE_POSITIVE", "DUPLICATE", "PROCESSED_INTERNALLY", "MITIGATED", "NOT_APPLICABLE"]
SEVS = [("ImportCritical", "CRITICAL"), ("ImportHigh", "HIGH"), ("ImportMedium", "MEDIUM"), ("ImportLow", "LOW"), ("ImportInfo", "INFO")]
failures = []
checks = 0


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        failures.append(msg)


class DeployFailure(Exception):
    pass


def to_int(value):
    try:
        return int(value)
    except ValueError:
        raise DeployFailure(value)


def evaluator(variables, parameters, context=None):
    """Evaluate an ARM or Logic App expression (leading [ ] or @) with the functions the filters use."""
    context = context or {}
    cache = {}

    def var(name):
        if name not in cache:
            cache[name] = run(variables[name])
        return cache[name]

    funcs = {
        "and": lambda *a: all(a), "or": lambda *a: any(a), "not": lambda v: not v, "equals": lambda a, b: a == b,
        "parameters": lambda n: parameters[n], "variables": var,
        "concat": lambda *p: (sum((list(x) for x in p), []) if p and isinstance(p[0], list) else "".join(map(str, p))),
        "json": json.loads, "int": to_int, "string": str, "empty": lambda v: not v, "length": len,
        "contains": lambda c, v: v in c, "coalesce": lambda *a: next((x for x in a if x is not None), None),
        "toUpper": lambda s: s.upper(), "createArray": lambda *a: list(a),
        "items": lambda n: context["items"], "item": lambda: context["items"], "body": lambda n: context["bodies"][n],
        "greater": lambda a, b: a > b,
    }

    def visit(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Subscript):
            base = visit(node.value)
            key = visit(node.slice)
            return base.get(key) if isinstance(base, dict) else None
        if isinstance(node, ast.Name) and node.id in ("true", "false"):
            return node.id == "true"
        if not isinstance(node, ast.Call):
            raise ValueError("unexpected expression node " + ast.dump(node))
        name = ast.unparse(node.func)
        if name == "arm_if":
            c, t, e = node.args
            return visit(t) if visit(c) else visit(e)
        return funcs[name.replace("arm_", "")](*(visit(a) for a in node.args))

    def run(expression):
        if not isinstance(expression, str) or expression[:1] not in "[@":
            return expression
        body = expression[1:-1] if expression[0] == "[" else expression[2:-1] if expression.startswith("@{") else expression[1:]
        # protect string literals, then make if/and/or/not callable names, then restore the strings
        lits = []
        body = re.sub(r"'(?:[^']|'')*'", lambda m: lits.append(m.group(0)) or f"__S{len(lits) - 1}__", body)
        body = body.replace("?[", "[")
        body = re.sub(r"\b(if|and|or|not)\(", r"arm_\1(", body)
        body = re.sub(r"__S(\d+)__", lambda m: repr(lits[int(m.group(1))][1:-1].replace("''", "'")), body)
        return visit(ast.parse(body, mode="eval").body)

    return run


def reference(open_, on_hold, closed, sev):
    """What the ordered spec says, written without reading the template."""
    statuses, allowed_status = [], []
    for sel, token, members in ((open_, "OPEN", ["OPEN"]), (on_hold, "ON_HOLD", ON_HOLD), (closed, "CLOSED", CLOSED)):
        if sel:
            statuses.append(token)
            allowed_status += members
    status_query = "" if len(statuses) == 3 else "".join(f"&status={s}" for s in statuses)
    chosen = [s for (n, s), on in zip(SEVS, sev) if on]
    sev_query = "" if len(chosen) == 5 else "".join(f"&severities={s}" for s in chosen)
    return status_query, sev_query, allowed_status, chosen


def pagination(template):
    wf = next(r for r in template["resources"] if r["type"] == "Microsoft.Logic/workflows")
    return wf, wf["properties"]["definition"]["actions"]


for label, rel in FILES.items():
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        template = json.load(f)
    # Every literal known-value list must match the reference groups, including
    # the page filters, both import gates, both audit messages and the On hold gate.
    known_lists = {
        tuple(["OPEN"] + ON_HOLD + CLOSED): 6,
        tuple(severity for _, severity in SEVS): 4,
        tuple(ON_HOLD): 1,
    }
    expected_values = set(value for group in known_lists for value in group)
    actual_lists = []
    for match in re.finditer(r"createArray\(([^()]*)\)", json.dumps(template)):
        values = tuple(re.findall(r"'([^']+)'", match.group(1)))
        if expected_values.intersection(values):
            actual_lists.append(values)
    for group, count in known_lists.items():
        check(actual_lists.count(group) == count,
              f"{label}: expected {count} identical known-value lists for {group}")
    check(len(actual_lists) == sum(known_lists.values()),
          f"{label}: unexpected known-value list")
    variables = template["variables"]
    base = {n: p["defaultValue"] for n, p in template["parameters"].items() if "defaultValue" in p}
    for name, default in (("ImportOpen", True), ("ImportOnHold", False), ("ImportClosed", False), ("ImportAllStatuses", False)):
        check(base.get(name) is default, f"{label}: {name} must default to {default}")
    for n, _ in SEVS:
        check(base.get(n) is True, f"{label}: {n} must default to true")

    def ev(params):
        return evaluator(variables, {**base, **params})

    # every status combination x every severity combination against the reference model
    for st in itertools.product([False, True], repeat=3):
        for sv in itertools.product([False, True], repeat=5):
            params = dict(zip(("ImportOpen", "ImportOnHold", "ImportClosed"), st)) | {n: on for (n, _), on in zip(SEVS, sv)}
            run = ev(params)
            want_s, want_v, want_allowed, want_sev = reference(*st, sv)
            tag = f"{label} status={st} severity={sv}"
            if not any(st):
                try:
                    run("[variables('importStatusQuery')]")
                    check(False, f"{tag}: no status selected must fail the deployment")
                except DeployFailure as e:
                    check("ImportOpen" in str(e) and "ImportOnHold" in str(e) and "ImportClosed" in str(e), f"{tag}: the error must name the three switches")
            else:
                check(run("[variables('importStatusQuery')]") == want_s, f"{tag}: status query differs")
                check(run("[variables('importAllowedStatuses')]") == want_allowed, f"{tag}: allowed statuses differ")
            if not any(sv):
                try:
                    run("[variables('importSeverityQuery')]")
                    check(False, f"{tag}: no severity selected must fail the deployment")
                except DeployFailure as e:
                    check("ImportCritical" in str(e), f"{tag}: the error must name the severity switches")
            else:
                check(run("[variables('importSeverityQuery')]") == want_v, f"{tag}: severity query differs")
                check(run("[variables('importAllowedSeverities')]") == want_sev, f"{tag}: allowed severities differ")
                check("," not in run("[variables('importSeverityQuery')]"), f"{tag}: severities must repeat the parameter, never join with a comma")

    # legacy ImportAllStatuses=true: all three groups, no status parameter, whatever the checkboxes say
    run = ev({"ImportAllStatuses": True, "ImportOpen": False})
    check(run("[variables('importStatusQuery')]") == "" and run("[variables('importEveryStatus')]") is True,
          f"{label}: ImportAllStatuses=true must import every status without a status parameter")
    check(sorted(run("[variables('importAllowedStatuses')]")) == sorted(["OPEN"] + ON_HOLD + CLOSED), f"{label}: ImportAllStatuses=true allows every status")

    wf, actions = pagination(template)
    wfp = wf["properties"]["parameters"]
    for name in ("ImportStatusQuery", "ImportSeverityQuery", "ImportAllowedStatuses", "ImportAllowedSeverities", "ImportOnHold", "ImportAllStatuses"):
        check(name in wfp and name in wf["properties"]["definition"]["parameters"], f"{label}: workflow parameter {name} missing")
    check(wfp["ImportAllStatuses"]["value"] == "[variables('importEveryStatus')]", f"{label}: the workflow must get the effective all-statuses flag")
    loop = actions["Pagination_Loop"]["actions"]
    call = loop["Get_SOCRadar_Page"]["inputs"]
    check("queries" not in call and "@{parameters('ImportStatusQuery')}@{parameters('ImportSeverityQuery')}" in call["uri"],
          f"{label}: the selection must be appended to the URI as repeated parameters")
    for needed in ("page=@{variables('page')}", "limit=100", "start_date=@{outputs('Calculate_Epoch_Start')}", "include_total_records=true"):
        check(needed in call["uri"], f"{label}: URI lost {needed}")
    backfill = json.dumps(actions["Backfill_Missing_Entities"])
    check("ImportStatusQuery" not in backfill and "ImportSeverityQuery" not in backfill, f"{label}: the backfill call by alarm id must not carry the filters")

    # page guard: a known alarm the API returned outside the selection is skipped and the run fails through the page
    # count; unknown or empty values are kept. (Terminate cannot sit inside an Until; the live deployment rejects it.)
    check("Check_Page_Is_Usable" not in loop, f"{label}: Terminate must not be nested in the Until loop")
    check(loop["Filter_Allowed_Alarms"]["runAfter"] == {"Filter_Unexpected_Alarms": ["Succeeded"]}, f"{label}: the allowed list is built after the unexpected one")
    check(loop["For_Each_Alarm"]["runAfter"] == {"Filter_Allowed_Alarms": ["Succeeded"]}, f"{label}: alarms are processed only after the filter check")
    check(loop["For_Each_Alarm"]["foreach"] == loop["For_Each_Alarm_AlertBacked"]["foreach"] == "@body('Filter_Allowed_Alarms')", f"{label}: both loops must read the allowed list")
    where_bad = loop["Filter_Unexpected_Alarms"]["inputs"]["where"]
    where_ok = loop["Filter_Allowed_Alarms"]["inputs"]["where"]
    counted = loop["Check_Page_Succeeded"]["expression"]["and"]
    verify = actions["Verify_Import_Complete"]
    check(any("pages_read" in json.dumps(c) for c in verify["expression"]["and"]) and "Terminate" in json.dumps(verify["else"]),
          f"{label}: an incomplete page count must fail the run and skip the checkpoint")
    gates = {"For_Each_Alarm": loop["For_Each_Alarm"]["actions"]["Check_If_Should_Import"]["expression"]["and"][0],
             "For_Each_Alarm_AlertBacked": loop["For_Each_Alarm_AlertBacked"]["actions"]["Check_AlertBacked_Should_Import"]["expression"]["and"][1]}
    audit = {"For_Each_Alarm": loop["For_Each_Alarm"]["actions"]["Check_If_Should_Import"]["actions"]["Check_If_Already_Exists"]["else"]["actions"]["Check_Audit_Enabled"]["actions"]["Log_Audit_Event"]["inputs"]["body"][0]["Message"],
             "For_Each_Alarm_AlertBacked": loop["For_Each_Alarm_AlertBacked"]["actions"]["Check_AlertBacked_Should_Import"]["actions"]["Check_Marker_Read"]["actions"]["Check_Alarm_Is_New"]["actions"]["Check_Audit_Enabled_AlertBacked"]["actions"]["Log_Alarm_Ingested_Event"]["inputs"]["body"][0]["Message"]}

    def simulate(params, alarms, loop_name="For_Each_Alarm", ok=True):
        """Returns (alarms imported, page counted as read, audit messages of the imported alarms)."""
        run = evaluator(variables, {**base, **params})
        wfparams = {"ImportStatusQuery": run("[variables('importStatusQuery')]"), "ImportSeverityQuery": run("[variables('importSeverityQuery')]"),
                    "ImportAllowedStatuses": run("[variables('importAllowedStatuses')]"), "ImportAllowedSeverities": run("[variables('importAllowedSeverities')]"),
                    "ImportAllStatuses": run("[variables('importEveryStatus')]")}
        bad = [a for a in alarms if evaluator({}, wfparams, {"items": a})(where_bad)]
        allowed = [a for a in alarms if evaluator({}, wfparams, {"items": a})(where_ok)]
        check(len(bad) + len(allowed) == len(alarms), f"{label}: every alarm is either unexpected or allowed")
        ctx = {"bodies": {"Parse_Page_Response": {"is_success": ok, "data": {"alarms": alarms}}, "Filter_Unexpected_Alarms": bad, "Filter_Allowed_Alarms": allowed}}
        done, messages = [], []
        for a in allowed:
            c2 = dict(ctx, items=a)
            ev2 = evaluator({}, wfparams, c2)
            if any(ev2(c["equals"][0]) == c["equals"][1] for c in gates[loop_name]["or"]):
                done.append(a)
                messages.append(ev2(audit[loop_name]))
        return done, all(evaluator({}, wfparams, ctx)(c["equals"][0]) == c["equals"][1] for c in counted), messages

    def al(sev, status): return {"alarm_risk_level": sev, "status": status}
    hi, lo, closed = al("HIGH", "OPEN"), al("LOW", "OPEN"), al("HIGH", "RESOLVED")
    only_high = {"ImportCritical": False, "ImportMedium": False, "ImportLow": False, "ImportInfo": False}
    for loop_name in gates:
        tag = f"{label}/{loop_name}"
        got = simulate(only_high, [hi], loop_name)
        check(got[0] == [hi] and got[1] is True, f"{tag}: an alarm inside the selection is imported and the page counted")
        got = simulate(only_high, [hi, lo], loop_name)
        check(got[0] == [hi] and got[1] is False, f"{tag}: a known LOW alarm under a HIGH-only filter is skipped, the rest imported, the page not counted")
        got = simulate({}, [lo, hi, closed], loop_name)
        check(got[0] == [lo, hi] and got[1] is False, f"{tag}: a known closed alarm under Open-only is skipped, the rest imported, the page not counted")
        got = simulate(only_high, [al("low", "OPEN"), hi], loop_name)
        check(got[0] == [hi] and got[1] is False, f"{tag}: severity comparison ignores case")
        got = simulate({}, [al("HIGH", "resolved"), hi], loop_name)
        check(got[0] == [hi] and got[1] is False, f"{tag}: status comparison ignores case")
        for odd in (al("SEVERE", "OPEN"), al("", "OPEN"), {"status": "OPEN"}, al("HIGH", "ESCALATED"), al("HIGH", ""), {"alarm_risk_level": "HIGH"}, al(None, None)):
            got = simulate(only_high, [odd, hi], loop_name)
            check(len(got[0]) == 2 and got[1] is True, f"{tag}: an unknown or empty value must not lose the alarm or fail the run: {odd}")
            check(any("not recognised" in m for m in got[2]) and not any("not recognised" in m for m in simulate(only_high, [hi], loop_name)[2]),
                  f"{tag}: an unrecognised alarm must leave an audit mark, a normal one not: {odd}")
        got = simulate({"ImportClosed": True}, [hi, closed], loop_name)
        check(got[0] == [hi, closed] and got[1] is True, f"{tag}: Open + Closed allows RESOLVED")
        check(simulate({}, [hi], loop_name, ok=False)[1] is False, f"{tag}: is_success=false must not count the page")
        every = {"ImportAllStatuses": True, "ImportCritical": True, "ImportHigh": True, "ImportMedium": True, "ImportLow": True, "ImportInfo": True}
        got = simulate(every, [lo, closed, al("SEVERE", "ESCALATED")], loop_name)
        check(len(got[0]) == 3 and got[1] is True, f"{tag}: with every box selected nothing is skipped or failed")

    # Direct mode: an ON HOLD alarm is an active incident only when On hold is selected
    direct = loop["For_Each_Alarm"]["actions"]["Check_If_Should_Import"]["actions"]["Check_If_Already_Exists"]["else"]["actions"]
    openstatus = direct["Check_If_Open_Status"]["expression"]
    check(json.dumps(openstatus).count("ImportOnHold") == 1 and "INVESTIGATING" in json.dumps(openstatus), f"{label}: Direct mode must treat ON HOLD as active only with ImportOnHold")
    # The page accepts known values regardless of case. Subsequent Direct incident
    # decisions must use that same interpretation, including status/classification.
    for status in ["OPEN"] + ON_HOLD + CLOSED + ["UNKNOWN", "", None]:
        spellings = (status, status.lower(), status.title()) if status else (status,)
        for spelling in spellings:
            for hold in (False, True):
                run = evaluator({}, {"ImportOnHold": hold}, {"items": al("HIGH", spelling)})
                open_gate = openstatus["or"][0]["equals"]
                hold_gate = openstatus["or"][1]["and"]
                active = run(open_gate[0]) == open_gate[1] or all(run(c["equals"][0]) == c["equals"][1] for c in hold_gate)
                check(active == (status in ("OPEN", None) or (hold and status in ON_HOLD)),
                      f"{label}: Direct active incident decision differs for {spelling}, On hold={hold}")
            mapping = direct["Check_If_Open_Status"]["else"]["actions"]["Map_Classification"]["inputs"]
            want = {"FALSE_POSITIVE": "FalsePositive", "MITIGATED": "BenignPositive", "RESOLVED": "TruePositive"}.get(status, "Undetermined")
            check(run(mapping) == want, f"{label}: classification differs for {spelling}")
    for severity, want in (("CRITICAL", "High"), ("HIGH", "High"), ("MEDIUM", "Medium"), ("LOW", "Low"), ("INFO", "Low"), ("UNKNOWN", "Low"), ("", "Low"), (None, "Low")):
        spellings = (severity, severity.lower(), severity.title()) if severity else (severity,)
        for spelling in spellings:
            run = evaluator({}, {}, {"items": al(spelling, "OPEN")})
            check(run(direct["Map_Severity"]["inputs"]) == want, f"{label}: Direct severity differs for {spelling}")

    # the form is a Sentinel- and Defender-friendly: no filter text in tags, nothing else changed in the call
    check(call["headers"]["User-Agent"].startswith("SOCRadar-Azure-Sentinel-Incidents-Import"), f"{label}: User-Agent must stay")

if failures:
    print("IMPORT FILTERS CHECK FAILED\n")
    for item in failures[:40]:
        print("  - " + item)
    print(f"\n{len(failures)} problem(s) in {checks} checks.")
    sys.exit(1)
print(f"Import filters: 8 status x 32 severity combinations, legacy switch, guard and gates verified in {checks} checks.")
