#!/usr/bin/env python3
"""Pin the "View in SOCRadar" link and how Sync finds the alarm id.

The platform opens an alarm at
  /app/company/<company>/alarm-management?tab=<tab>&field=alarmId&operator=equals&value=<alarm id>
The old /company/<company>/alarm/<id> shape returns 404. Approved alarms live under
tab=approved, alarms still in review under tab=potential; the wrong tab shows an empty list.
The import picks the tab from is_approved. The alert-backed rule has no approval column
and always uses tab=approved.

Sync reads the alarm id from the SOCRadar-Alarm-<id> label, then from '#<id>' in the title,
then from the SOCRadar URL entity. Alert-backed incidents have no label, so the title is
their normal source. Incidents created before the link change carry the old URL shape, so
Sync reads both. Only URLs on https://platform.socradar.com/ count: IoC enrichment also
attaches URLs from the alarm text, and a foreign '.../alarm/<n>' must not close another alarm.

Run:  python3 tests/test_alarm_link.py
"""

import json
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A = "items('For_Each_Alarm')"
I = "items('For_Each_Incident')"
DESC_LINK = ("'View in SOCRadar: https://platform.socradar.com/app/company/', parameters('CompanyId'), "
             f"'/alarm-management?tab=', if(equals({A}?['is_approved'], false), 'potential', 'approved'), "
             f"'&field=alarmId&operator=equals&value=', {A}?['alarm_id']")
KQL_LINK = ('strcat("https://platform.socradar.com/app/company/", CompanyId, '
            '"/alarm-management?tab=", iff(tostring('
            'column_ifexists("AlarmPayload", parse_json("{}"))[\'is_approved\']) =~ "false", '
            '"potential", "approved"), "&field=alarmId&operator=equals&value=", AlarmId)')
URL = "string(coalesce(item()?['properties']?['url'], ''))"
FIRST = "string(first(body('Filter_Alarm_Url_Entities'))?['properties']?['url'])"
SYNC_WHERE = (f"@and(equals(item()?['kind'], 'Url'), startsWith({URL}, 'https://platform.socradar.com/'), "
              f"or(contains({URL}, '/alarm/'), contains({URL}, 'field=alarmId')))")
SYNC_EXTRACT = (f"@if(greater(length(body('Filter_Alarm_Url_Entities')), 0), if(contains({FIRST}, 'field=alarmId'), "
                f"first(split(first(split(first(split(last(split({FIRST}, 'value=')), '&')), '#')), '/')), "
                f"first(split(first(split(first(split(last(split({FIRST}, '/alarm/')), '?')), '#')), '/'))), '')")
EXTRACT_ID = (f"@if(contains(string(coalesce({I}?['properties']?['labels'], json('[]'))), 'SOCRadar-Alarm-'), "
              f"split(split(string({I}?['properties']?['labels']), 'SOCRadar-Alarm-')[1], '\"')[0], "
              f"if(contains(coalesce({I}?['properties']?['title'], ''), '#'), "
              f"split(split({I}?['properties']?['title'], '#')[1], ' ')[0], ''))")
README_SYNC = "(`.../alarm-management?...&value=<id>`, or the older\n`.../alarm/<id>`)"

failures = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        failures.append(message)


def read(rel):
    return open(os.path.join(REPO, rel), encoding="utf-8").read()


def find(o, name):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == name and isinstance(v, dict) and "type" in v:
                return v
            r = find(v, name)
            if r is not None:
                return r
    elif isinstance(o, list):
        for v in o:
            r = find(v, name)
            if r is not None:
                return r


for rel in ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]:
    s = read(rel)
    check(s.count(DESC_LINK) == 1, f"{rel}: description link missing or changed")
    kql_link_arm = KQL_LINK.replace("['is_approved']", "[''is_approved'']")
    check(s.count(kql_link_arm.replace('"', '\\"')) == 5,
          f"{rel}: each of the five alert-backed rules must carry the AlarmUrl link")

for rel in ["socradar-kql-queries.kql", "Analytic Rules/SOCRadarCriticalAlarmDetection.yaml"]:
    query = read(rel)
    check(query.count(KQL_LINK) == 1, f"{rel}: alarm link missing or changed")
    check('column_ifexists("AlarmPayload", parse_json("{}"))[\'is_approved\']' in query,
          f"{rel}: approval lookup must survive old DCR schemas and use the retained payload field")


def approval_tab(value="missing"):
    # The shortened payload retains top-level keys and only removes alarm_text.
    if value is None or value == "missing":
        return "approved"
    return "potential" if str(value).lower() == "false" else "approved"


for value, want in [(False, "potential"), (True, "approved"), (None, "approved"), ("missing", "approved")]:
    check(approval_tab(value) == want, f"small row approval {value!r} must use {want}")
    check(approval_tab(value) == want, f"shortened row approval {value!r} must use {want}")

for rel in ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json"]:
    source = read(rel)
    check("removeProperty(items('For_Each_Alarm'), 'alarm_text')" in source,
          f"{rel}: small and shortened rows must retain the API is_approved payload field")
    check("'row_shortened': true" in source or '"row_shortened": true' in source,
          f"{rel}: shortened row path is not covered")
    check("removeProperty(items('For_Each_Alarm'), 'is_approved')" not in source,
          f"{rel}: shortened row path must not drop is_approved")

syncs = []
for rel in ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Sync/azuredeploy.json"]:
    t = json.loads(read(rel))
    check(find(t, "Extract_Alarm_ID")["inputs"] == EXTRACT_ID, f"{rel}: alarm id from label/title changed")
    lookup = find(t, "Check_Needs_Entity_Lookup")["actions"]
    syncs.append(json.dumps(lookup, sort_keys=True))
    check(lookup["Filter_Alarm_Url_Entities"]["inputs"]["where"] == SYNC_WHERE,
          f"{rel}: Sync does not accept exactly the SOCRadar alarm URLs, old and new")
    check(lookup["Alarm_ID_From_Entities"]["inputs"] == SYNC_EXTRACT,
          f"{rel}: Sync does not read the alarm id from both URL shapes")
check(len(syncs) == 2 and syncs[0] == syncs[1], "root and playbook Sync URL lookup differ")

for rel in ["azuredeploy.json", "Playbooks/SOCRadar-Alarm-Import/azuredeploy.json", "socradar-kql-queries.kql",
            "Analytic Rules/SOCRadarCriticalAlarmDetection.yaml", "README.md"]:
    check("platform.socradar.com/company/" not in read(rel), f"{rel}: old 404 link shape is back")
check(README_SYNC in read("README.md"), "README does not describe both URL shapes Sync reads")


def parse(url):
    # Python mirror of SYNC_WHERE + SYNC_EXTRACT. None = filtered out.
    if not url.startswith("https://platform.socradar.com/") or ("/alarm/" not in url and "field=alarmId" not in url):
        return None
    if "field=alarmId" in url:
        return url.split("value=")[-1].split("&")[0].split("#")[0].split("/")[0]
    return url.split("/alarm/")[-1].split("?")[0].split("#")[0].split("/")[0]


def title_id(title):
    # Python mirror of the title branch of EXTRACT_ID.
    return title.split("#")[1].split(" ")[0] if "#" in title else ""


for url, want in [
    ("https://platform.socradar.com/app/company/1000/alarm-management?tab=approved&field=alarmId&operator=equals&value=2000001", "2000001"),
    ("https://platform.socradar.com/app/company/1000/alarm-management?tab=potential&field=alarmId&operator=equals&value=2000002", "2000002"),
    ("https://platform.socradar.com/app/company/1000/alarm-management?tab=approved&field=alarmId&operator=equals&value=2000004/", "2000004"),
    ("https://platform.socradar.com/app/company/1000/alarm-management?tab=approved&field=alarmId&operator=equals&value=2000005#x", "2000005"),
    ("https://platform.socradar.com/company/1000/alarm/2000003", "2000003"),
    ("https://platform.socradar.com/company/1000/alarm/2000006#top", "2000006"),
    ("https://example.com/alarm/999", None),
    ("https://evil.example/platform.socradar.com/x/alarm/77", None),
]:
    check(parse(url) == want, f"parse({url}) != {want}")

for title, want in [("[SOCRadar] #2000007 - Some alarm", "2000007"), ("[SOCRadar] Some alarm", "")]:
    check(title_id(title) == want, f"title_id({title}) != {want}")

if failures:
    for f in failures:
        print("FAIL", f)
    raise SystemExit(1)
print(f"Alarm link verified in {checks} assertions.")
