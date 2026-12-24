#!/usr/bin/env python3
"""Checks for the MaskSensitiveData option (synthetic data only, no Azure access).

The masking rules are read out of the templates' own KQL and replayed with Python's re,
The patterns use only syntax that
behaved the same in a data collection rule fed synthetic rows.

Run: python3 tests/test_masking.py
"""
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ROOT = "azuredeploy.json"
ALARMS = "Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json"
AUDIT = "Playbooks/SOCRadar-Audit-Infrastructure/azuredeploy.json"
M = "********"

failures = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        failures.append(message)


def load(path):
    return json.loads((REPO / path).read_text(encoding="utf-8"))


def rules(kql, column):
    """(pattern, rewrite) pairs applied to one column, innermost replace() first."""
    part = next(p for p in kql.split("| extend ") if p.startswith(column + " ="))
    found = re.findall(r"@'([^']*)', @'([^']*)'", part)
    return list(reversed(found))


def apply(chain, text):
    for pattern, rewrite in chain:
        text = re.sub(pattern, rewrite, text)
    return text


def serialize(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


TEXT = ("Open https://a.example.com/x?token=SYNTOKEN1&id=7\n"
        "Password: SynPw!9\n**Password**: SynPw2\nCard: 4111 1111 1111 1111\nMaestro 6759649826438453\n"
        "CVV:        987\nCard Number: 1234567812345678\npin=4321\nAWS secret_token: SYNSECRET\n"
        "4111111111111111|||321\n4111111111111111|12|2029|654\n"
        "user bob@example.com ip 10.1.2.3 hash 4111111111111111aaaa id 1700000000000")
TEXT_SECRETS = ["SYNTOKEN1", "SynPw!9", "SynPw2", "4111 1111", "6759649826438453", "987", "1234567812345678",
                "4321", "SYNSECRET", "321", "654"]
TEXT_KEPT = ["|12|2029|", "bob@example.com", "10.1.2.3", "4111111111111111aaaa", "1700000000000", "https://a.example.com/x?",
             "&id=7"]
CONTENT = {
    "card_number": "6011000990139424", "cvv": 987, "PIN": "1234", "api_key": "SYNKEY", "token": ["SYNA", "SYNB"],
    "client_secret": "SYNCLIENT",
    "credential_details": [{"User": "bob@example.com", "URL": "https://u:SynUrlPw@h.example.com/p",
                            "Password": "Sy\"n\\Pw,&x y"}],
    "password_type": "plain", "hasCvv": True, "Secret": None, "key": "asset-key", "shipping": "pinhead",
    "domain": "example.com", "phishing_domain": "bad.example.net", "compromised_ips": ["10.9.8.7"],
    "date": "2026-12-24T10:00:00", "cred_password_sha256": "ab" * 32, "note": "x\nCard Number: 5555555555554444 end",
}
CONTENT_SECRETS = ["6011000990139424", "1234", "SYNKEY", "SYNA", "SYNB", "SYNCLIENT", "SynUrlPw", "Pw,&x",
                   "5555555555554444"]
UNCHANGED = ["password_type", "hasCvv", "Secret", "key", "shipping", "domain", "phishing_domain",
             "compromised_ips", "date", "cred_password_sha256"]
PAYLOAD = {"alarm_id": 4111111111111111, "alarm_text": TEXT, "content": CONTENT}


def masked_row(mask_kql):
    payload = apply(rules(mask_kql, "AlarmPayload"), serialize(PAYLOAD))
    return payload, apply(rules(mask_kql, "AlarmText"), TEXT), apply(
        rules(mask_kql, "IoCUrl1"), "https://a.example.com/x?token=SYNTOKEN1")


def problems(mask_kql, audit_kql):
    out = []
    payload, text, url = masked_row(mask_kql)
    audit = apply(rules(audit_kql, "FullAlarmJson"), serialize(PAYLOAD))
    for name, value in (("AlarmPayload", payload), ("FullAlarmJson", audit)):
        try:
            data = json.loads(value)
        except ValueError:
            out.append(f"{name} is not valid JSON")
            continue
        content = data["content"]
        for key in ("card_number", "cvv", "PIN", "api_key", "token", "client_secret"):
            if content[key] != M:
                out.append(f"{name}: {key} not masked")
        row = content["credential_details"][0]
        if row["Password"] != M or row["User"] != "bob@example.com":
            out.append(f"{name}: credential row wrong")
        if any(content[key] != CONTENT[key] for key in UNCHANGED) or data["alarm_id"] != PAYLOAD["alarm_id"]:
            out.append(f"{name}: a non-sensitive value changed")
        decoded = serialize(data)
        out += [f"{name}: {s!r} left" for s in CONTENT_SECRETS + TEXT_SECRETS
                if re.search(r"(?<![A-Za-z0-9])" + re.escape(s) + r"(?![A-Za-z0-9])", data["alarm_text"] + decoded)]
    out += [f"AlarmText: {s!r} left" for s in TEXT_SECRETS if s in text]
    out += [f"AlarmText: {s!r} lost" for s in TEXT_KEPT if s not in text]
    if url != "https://a.example.com/x?token=" + M:
        out.append("IoCUrl1 not masked")
    return out


def main():
    root = load(ROOT)
    mask_kql = root["variables"]["alarmsMaskKql"]
    audit_kql = root["variables"]["auditMaskKql"]
    for failure in problems(mask_kql, audit_kql):
        check(False, failure)

    # Off (the default) must hand the DCR exactly the unmasked transform.
    for path in (ROOT, ALARMS, AUDIT):
        doc = load(path)
        param = doc["parameters"]["MaskSensitiveData"]
        check(param["type"] == "bool" and param["defaultValue"] is False, f"{path}: masking must default to off")
        for resource in doc["resources"]:
            if resource["type"] != "Microsoft.Insights/dataCollectionRules":
                continue
            kql = resource["properties"]["dataFlows"][0]["transformKql"]
            if "Audit" in resource["name"]:
                expected = "[if(parameters('MaskSensitiveData'), variables('auditMaskKql'), 'source')]"
            else:
                expected = ("[if(parameters('MaskSensitiveData'), concat('source', variables('alarmsMaskKql'), "
                            "substring(variables('alarmsTransformKql'), 6)), variables('alarmsTransformKql'))]")
            check(kql == expected, f"{path}: unexpected transform expression")
        for name in ("alarmsMaskKql", "auditMaskKql"):
            if name in doc["variables"]:
                check(doc["variables"][name] == root["variables"][name], f"{path}: {name} drifted")
                built = "source" + mask_kql + doc["variables"].get("alarmsTransformKql", "")[6:]
                check(len(built) <= 15360, f"{path}: transform over the 15360 character DCR limit")

    # Direct mode with masking must fail the deployment before anything is created.
    guard = next(r for r in root["resources"] if r.get("name") == "precheck-mask-mode")
    check(guard["condition"] == "[and(parameters('MaskSensitiveData'), equals(parameters('IncidentMode'), 'Direct'))]",
          "guard condition differs")
    check(guard["properties"]["template"]["parameters"]["IncidentMode"]["allowedValues"] == ["AlertBacked"],
          "guard must reject Direct")
    gate = "[resourceId('Microsoft.Resources/deployments', 'precheck-mask-mode')]"
    free = [r["name"] for r in root["resources"]
            if not str(r.get("name")).startswith("precheck-") and gate not in r.get("dependsOn", [])]
    check(not free, f"resources not waiting for the masking guard: {free}")

    deps = {r["name"]: re.findall(r"'(precheck-[a-z-]+)'", " ".join(r.get("dependsOn", [])))
            for r in root["resources"] if str(r.get("name")).startswith("precheck-")}

    def loops(name, seen):
        return name in seen or any(loops(n, seen | {name}) for n in deps.get(name, []))

    check(not any(loops(n, frozenset()) for n in deps), f"precheck deployments depend on each other: {deps}")

    # Each rule must matter: dropping any one of them has to be noticed.
    pairs = re.findall(r"replace\(@'[^']*', @'[^']*', ", mask_kql)
    unique = list(dict.fromkeys(pairs))
    caught = sum(bool(problems(mask_kql.replace(p, "replace(@'(?!)', @'', "),
                               audit_kql.replace(p, "replace(@'(?!)', @'', "))) for p in unique)
    check(caught == len(unique), f"mutations caught {caught}/{len(unique)}")

    if failures:
        print("MASKING CHECK FAILED")
        print("\n".join(failures))
        return 1
    print(f"Masking verified in {checks} checks; {caught}/{len(unique)} removed-rule mutations caught.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
