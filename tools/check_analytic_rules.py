#!/usr/bin/env python3
"""Check each Analytic Rule against the schema and metadata Azure will enforce.

Three defects shipped in one rule and each needed a different depth to find:
a column that does not exist (only running the query shows it), a severity
literal in the wrong case (only the ingested data shows it), and a technique
with no matching tactic (only a real ARM PUT shows it). This gate reproduces
all three offline so the next one is caught before it is published.
"""
import glob
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Columns Log Analytics adds to every custom table.
BUILTIN_COLUMNS = {
    "TimeGenerated", "Type", "TenantId", "_ResourceId", "_ItemId",
    "_BilledSize", "_IsBillable", "_SubscriptionId", "SourceSystem",
    "MG", "Computer", "RawData",
}

# KQL surface used by these rules. An identifier here is never a column.
KQL_WORDS = {
    "let", "where", "extend", "project", "summarize", "by", "and", "or", "not",
    "in", "has", "contains", "startswith", "endswith", "join", "on", "union",
    "take", "limit", "top", "sort", "order", "asc", "desc", "distinct",
    "count", "countif", "dcount", "sum", "avg", "min", "max", "make_set",
    "make_list", "ago", "now", "toscalar", "tostring", "toint", "tolong",
    "todouble", "todatetime", "todynamic", "column_ifexists", "round", "strcat", "extract",
    "extract_all", "split", "substring", "isnotempty", "isempty", "isnull",
    "isnotnull", "coalesce", "iff", "iif", "case", "bin", "parse_json",
    "array_length", "materialize", "datetime", "timespan", "true", "false",
    "d", "h", "m", "s", "print", "mv_expand", "evaluate", "narrow",
    "kind", "leftouter", "real", "null",
}

# Techniques used by this repo, mapped to their ATT&CK tactics. Azure rejects a
# rule whose technique has no matching tactic, with an error that names neither.
TECHNIQUE_TACTICS = {
    "T1056": {"Collection", "CredentialAccess"},
    "T1071": {"CommandAndControl"},
    "T1078": {"DefenseEvasion", "Persistence", "PrivilegeEscalation", "InitialAccess"},
    "T1110": {"CredentialAccess"},
    "T1190": {"InitialAccess"},
    "T1195": {"InitialAccess"},
    "T1485": {"Impact"},
    "T1526": {"Discovery"},
    "T1555": {"CredentialAccess"},
    "T1566": {"InitialAccess"},
    "T1567": {"Exfiltration"},
    "T1583": {"ResourceDevelopment"},
    "T1589": {"Reconnaissance"},
    "T1591": {"Reconnaissance"},
    "T1593": {"Reconnaissance"},
    "T1595": {"Reconnaissance"},
    "T1596": {"Reconnaissance"},
}

VALID_TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
    "Collection", "Exfiltration", "CommandAndControl", "Impact",
}

# SOCRadar sends risk levels uppercase; the import playbook passes them through
# unchanged (see its Map_Severity action). KQL string comparison is case
# sensitive, so a rule written in title case matches nothing and stays silent.
UPPERCASE_VALUE_COLUMNS = {"Severity", "Status"}


def custom_table_schemas():
    """Column names per custom table, read from the DCR stream declarations."""
    schemas = {}
    for path in [os.path.join(ROOT, "azuredeploy.json")] + sorted(
        glob.glob(os.path.join(ROOT, "Playbooks", "*", "azuredeploy.json"))
    ):
        with open(path) as handle:
            template = json.load(handle)
        variables = template.get("variables", {})
        for resource in template.get("resources", []):
            if resource.get("type") != "Microsoft.Insights/dataCollectionRules":
                continue
            declarations = resource["properties"].get("streamDeclarations", {})
            for stream, body in declarations.items():
                name = stream
                match = re.fullmatch(r"\[variables\('([^']+)'\)\]", stream)
                if match:
                    name = variables.get(match.group(1), stream)
                table = name.split("Custom-", 1)[-1]
                columns = {column["name"] for column in body["columns"]}
                schemas.setdefault(table, set()).update(columns)
    return schemas


def strip_strings(query):
    """Blank out string literals so their contents are not read as identifiers."""
    query = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', query)
    return re.sub(r"@?'(?:[^'\\]|\\.)*'", "''", query)


def defined_in_query(query):
    """Names the query itself introduces, which need not exist in the table."""
    names = set(re.findall(r"\b(?:let|extend|project|summarize)\s+([A-Za-z_]\w*)\s*=", query))
    names |= set(re.findall(r",\s*([A-Za-z_]\w*)\s*=", query))
    names |= set(re.findall(r"\bby\s+([A-Za-z_]\w*)", query))
    return names


def string_literals_for(query, column):
    """Literals a query compares against the given column."""
    pattern = re.compile(
        rf"\b{column}\b\s*(==|=~|!=|in~?\s*\(|has|contains)\s*([^|\n]*)"
    )
    found = []
    for operator, tail in pattern.findall(query):
        case_insensitive = "~" in operator
        for literal in re.findall(r'"([^"]*)"', tail):
            found.append((literal, case_insensitive))
    return found


def check_rule(path, schemas):
    with open(path) as handle:
        rule = yaml.safe_load(handle)
    problems = []
    query = rule.get("query", "")
    clean = strip_strings(query)

    tables = [table for table in schemas if re.search(rf"\b{re.escape(table)}\b", clean)]
    if tables:
        known = set(BUILTIN_COLUMNS) | defined_in_query(clean) | set(tables) | KQL_WORDS
        for table in tables:
            known |= schemas[table]
        for identifier in sorted(set(re.findall(r"\b[A-Za-z_]\w*\b", clean))):
            if identifier in known or identifier.isdigit():
                continue
            problems.append(
                f"query uses '{identifier}', which is not a column of {'/'.join(tables)} "
                "and is not defined by the query"
            )
        for column in UPPERCASE_VALUE_COLUMNS & set().union(*(schemas[t] for t in tables)):
            for literal, case_insensitive in string_literals_for(query, column):
                if case_insensitive or not literal or literal.isdigit():
                    continue
                if literal != literal.upper():
                    problems.append(
                        f"'{column}' is compared to \"{literal}\" but SOCRadar sends "
                        f"\"{literal.upper()}\"; the rule would match nothing"
                    )

    # This repo ships no data connector definition, so a connectorId here names something
    # that does not exist and the rule shows a broken data-connector requirement.
    if rule.get("requiredDataConnectors"):
        problems.append("requiredDataConnectors must be [] : this repo defines no data connector")

    tactics = set(rule.get("tactics", []))
    for technique in rule.get("relevantTechniques", []):
        expected = TECHNIQUE_TACTICS.get(technique)
        if expected is None:
            problems.append(
                f"{technique} has no tactic mapping here; add it to TECHNIQUE_TACTICS "
                "so this gate can check it"
            )
        elif not (expected & tactics):
            problems.append(
                f"{technique} needs one of {sorted(expected)} in tactics, which lists "
                f"{sorted(tactics)}; Azure rejects the rule on deployment"
            )
    return problems


def arm_alert_rules(node):
    """Scheduled rules the one-click template deploys (nested inside the playbook deployments)."""
    if isinstance(node, dict):
        if node.get("type") == "Microsoft.OperationalInsights/workspaces/providers/alertRules":
            yield node["properties"]
        for value in node.values():
            yield from arm_alert_rules(value)
    elif isinstance(node, list):
        for value in node:
            yield from arm_alert_rules(value)


def check_arm_rules():
    """Same technique/tactic gate for the alert-backed rules inside azuredeploy.json."""
    with open(os.path.join(ROOT, "azuredeploy.json")) as handle:
        template = json.load(handle)
    problems = []
    rules = list(arm_alert_rules(template))
    for props in rules:
        name = props.get("displayName", "?")
        tactics = set(props.get("tactics", []))
        if not tactics:
            problems.append(f"{name}: tactics is empty; Defender scores an incident without tactics at 1")
        if not tactics <= VALID_TACTICS:
            problems.append(f"{name}: unknown tactic {sorted(tactics - VALID_TACTICS)}")
        if len(tactics) > 5:
            problems.append(f"{name}: {len(tactics)} tactics; a rule takes at most 5")
        for technique in props.get("techniques", []):
            expected = TECHNIQUE_TACTICS.get(technique)
            if expected is None:
                problems.append(f"{name}: {technique} has no tactic mapping here")
            elif not (expected & tactics):
                problems.append(f"{name}: {technique} needs one of {sorted(expected)}, tactics lists {sorted(tactics)}")
    return rules, problems


def main():
    schemas = custom_table_schemas()
    if not schemas:
        print("no DCR stream declarations found - the gate cannot check anything")
        return 1
    paths = sorted(glob.glob(os.path.join(ROOT, "Analytic Rules", "*.yaml")))
    if not paths:
        print("no analytic rules found")
        return 1
    failed = False
    for path in paths:
        name = os.path.basename(path)
        problems = check_rule(path, schemas)
        if problems:
            failed = True
            print(f"{name}:")
            for problem in problems:
                print(f"  {problem}")
        else:
            print(f"{name}: ok")
    arm_rules, arm_problems = check_arm_rules()
    for problem in arm_problems:
        print(f"azuredeploy.json: {problem}")
    if arm_problems or not arm_rules:
        failed = True
    else:
        print(f"azuredeploy.json: {len(arm_rules)} alert-backed rule(s) ok (tactics, techniques)")
    if failed:
        return 1
    print(f"{len(paths)} rule(s) checked against {len(schemas)} custom table schema(s).")
    print("Built-in tables such as SecurityIncident are not column-checked here.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
