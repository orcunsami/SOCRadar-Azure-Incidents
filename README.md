# SOCRadar Alarms for Microsoft Sentinel

Bidirectional integration between SOCRadar and Microsoft Sentinel. Alarms come in as incidents, closed incidents sync back.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Forcunsami%2FSOCRadar-Azure-Incidents%2Fmaster%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Forcunsami%2FSOCRadar-Azure-Incidents%2Fmaster%2FcreateUiDefinition.json)

Use **Next** to go through Basics, Scheduling, Incidents and Sync, and Additional features in order.

Step-by-step guide with screenshots: [docs/setup-guide.md](docs/setup-guide.md)

## Architecture

### Alarm Import

Pulls alarms from SOCRadar and opens Microsoft Sentinel incidents. Each incident is titled
`[SOCRadar] #<alarm id> - <title>` and labelled with the alarm id, type, subtype and SOCRadar
severity. The portal form defaults to **All**. The ARM template defaults to **Open** only. See [Import window and
de-duplication](#import-window-and-de-duplication) for how it picks its window and skips alarms
it has already imported.

```mermaid
flowchart LR
    A["SOCRadar Platform<br/>Alarms API"] --> B["SOCRadar-Alarm-Import<br/>Logic App"]
    B --> C["Microsoft Sentinel<br/>Incidents"]
```

### Alarm Sync

When you close a SOCRadar-labelled incident in Microsoft Sentinel, the classification maps back to a SOCRadar status and the alarm is updated.

```mermaid
flowchart LR
    A["Microsoft Sentinel<br/>Closed Incidents"] --> B["SOCRadar-Alarm-Sync<br/>Logic App"]
    B --> C["SOCRadar Platform<br/>status update"]
```

Sync looks at closed SOCRadar incidents modified in the last 24 hours that do not have the `Synced` label
yet, so a closure whose write failed, or that happened while Sync was off, is retried on every
run until it goes through. An incident closed more than 24 hours before Sync could write it is
not retried. If a page of that incident query fails, the run ends Failed (`SyncIncomplete`)
and the next run starts over.

### Analytics

Alarms and audit events are also written to custom Log Analytics tables. Hunting queries, analytic rules, and the workbook read from them. All three (audit, alarms table, workbook) are toggleable at deploy time.

### IOC Enrichment (optional add-on)

Deployed separately from the main template. When an incident is created, this playbook looks up each related entity (IP, domain, URL, file hash) in **SOCRadar IOC Enrichment** and posts a comment with the risk score, signal strength, categorization, and threat actors.

```mermaid
flowchart LR
    A["Microsoft Sentinel<br/>Incident"] --> B["SOCRadar-IOC-Enrichment<br/>Logic App"]
    B --> C["SOCRadar IOC Enrichment<br/>indicator_details API"]
    C --> D["Incident Comment<br/>risk score + context"]
```

Deploy `Playbooks/SOCRadar-IOC-Enrichment/azuredeploy.json` on its own:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Forcunsami%2FSOCRadar-Azure-Incidents%2Fmaster%2FPlaybooks%2FSOCRadar-IOC-Enrichment%2Fazuredeploy.json)

Notes:

- `SocradarApiKey` is your normal company key (same one used by Import/Sync), used here to fetch the original alarm's related entities. IOC enrichment itself needs a **separate** key with the **IOC Enrichment** entitlement (Standard Licensed APIs / advanced tier -- contact integration@socradar.io). Set `SocradarIocApiKey` to that key; leave it empty to reuse `SocradarApiKey` for enrichment too. If the key used for enrichment lacks the entitlement, calls return HTTP 402 and nothing is enriched; the playbook then posts a single summary comment that lists the indicators under "Not enriched". It does not name the cause, so look for HTTP 402 in the run history.
- `MaxIndicators` (default `20`) caps how many indicators one incident enriches. Each enrichment spends one SOCRadar API credit, and an alarm incident can carry 100 entities, so raise it only if your credit budget allows.
- `RiskScoreThreshold` (default `0`) -- only comments when the score is at or above this value. Benign whitelisted indicators scoring 0 are skipped.
- Indicators that are still being looked up (HTTP 202) or that failed are collected into one summary comment instead of one comment each.
- Microsoft Sentinel needs permission on this resource group before it can run the playbook. Either pass `SentinelServicePrincipalObjectId` at deploy time, or afterwards open **Microsoft Sentinel > Settings > Playbook permissions > Configure permissions** and add this resource group. Without it, running the playbook fails with `Missing required permissions for Microsoft Sentinel on the playbook resource`.

  ```bash
  az ad sp list --filter "appId eq '98785600-1bb7-4fb9-b9fa-19afe2c8a360'" --query "[0].id" -o tsv
  ```

- After deployment, create a Microsoft Sentinel **automation rule** (when an incident is created -> run this playbook) in the portal.
- Microsoft Sentinel **Responder** role is sufficient for the playbook itself.

## Prerequisites

- Microsoft Sentinel workspace -- `WorkspaceName` must be an existing workspace, unless you set
  `DeployNewWorkspace` to `true`, which creates it as part of this deployment
- SOCRadar API key and Company ID

## Parameters

### Required

| Parameter | Description |
|-----------|-------------|
| `WorkspaceName` | Microsoft Sentinel workspace name (not the GUID) |
| `SocradarApiKey` | Your SOCRadar API key |
| `CompanyId` | Your SOCRadar company ID |

A wrong `WorkspaceName` with `DeployNewWorkspace=false` now fails before anything is created.
The deployment resolves the workspace in a `precheck-workspace-exists` step that every other
resource waits on, so the resource group is left empty and the only failed operation is that
one step. Measured on a fresh resource group: `0` resources afterwards.

This used to half-install. Depending on the workspace resource was not enough, because ARM
counts a resource whose `condition` is false as a satisfied dependency -- so the checkpoint
storage account, the Data Collection Endpoint, the workbook, the Microsoft Sentinel API
connection and an **enabled** SOCRadar-Alarm-Sync Logic App were all created, and only then did
the deployment fail. If you are looking at a resource group in that state from an earlier
attempt, redeploying over it with the correct name reconciles it; the Logic App in it is
billable until then, so disable it or delete the resource group.

`DeployNewWorkspace` defaults to `false`, so a typo fails instead of creating a second, empty
workspace under the misspelled name. Set it `true` to create the workspace in this deployment;
the pre-check is skipped in that mode, because the workspace may not exist yet.

### Redeploy to fix a failed deployment -- do not delete the Logic Apps first

Redeploying over the same resource group is the way to fix a failed or partial deployment.
It keeps the Import daily schedule (Day/1 and every 24 hours) and re-enables the Logic Apps.
Analytics rule timing, query and state, and Sync, return to the template values; the form does not remember earlier parameter values.
Deleting the Logic Apps and starting again is **not**, and this is the one recovery
step that makes things worse.

The role assignments are named after the workspace and the playbook, not after the identity
they grant. Deleting a Logic App leaves its assignment behind at workspace scope with a
principal that no longer exists. The next deployment creates a new Logic App with a new
identity, computes the same assignment name, and Azure refuses to move an existing assignment
to a different principal:

```
RoleAssignmentUpdateNotPermitted
Tenant ID, application ID, principal ID, and scope are not allowed to be updated.
```

To recover, delete the orphaned assignments and redeploy. An orphan is the one with no
`principalName` -- its principal is gone:

```bash
WS=$(az monitor log-analytics workspace show -g <workspace-rg> -n <workspace> --query id -o tsv)
az role assignment list --scope "$WS" \
  --query "[?principalName==null].{name:name, role:roleDefinitionName}" -o table
az role assignment delete --ids "$WS/providers/Microsoft.Authorization/roleAssignments/<name>"
```

Measured: after that, the same deployment succeeds in 34 seconds and both Logic Apps come back.

The pre-check cannot catch this -- ARM can assert that a resource exists, not that it is
absent. Renaming the assignments is not an option either: Azure rejects a second assignment for
the same identity, role and scope with `RoleAssignmentExists`, so a new naming scheme would
break redeployment for every existing install. Both measured.

The same collision is why two installs cannot share one workspace. For several SOCRadar
companies in one workspace, use the MSSP edition, which is built for it.

### Cross-RG: Microsoft Sentinel must already be onboarded, and AlertBacked is not available

When `WorkspaceResourceGroup` points somewhere else, this template does not onboard the
workspace -- both the Microsoft Sentinel solution and its onboarding state are only created in
the deployment resource group. A `precheck-external-workspace` step therefore reads the
workspace's onboarding state and stops the deployment if Microsoft Sentinel is not there:

```
Microsoft Sentinel was not found on the workspace '<name>'
```

This used to succeed. The deployment went green and the integration was dead, because a
workspace can carry the Microsoft Sentinel solution and still have no onboarding state.

**Defender compatible (IncidentMode=AlertBacked)** is the default. In the portal, **Workspace resource group (optional)** appears
under **Incident mode** only in **Direct (Microsoft Sentinel only)**. For a cross-RG ARM deployment, set `IncidentMode=Direct`. Without
it, the same step rejects the deployment during template validation, before anything is created:

```
The provided value for the template parameter 'IncidentMode' is not valid.
The value 'AlertBacked' is not part of the allowed value(s): 'Direct'.
```

Alert-backed mode needs `SOCRadar_Alarms_CL` and its data collection rule, and this template
only creates those in its own resource group -- but the analytics rule that queries the table
is gated on `IncidentMode` alone, so it would have been created against a table that does not
exist. Deploy into the workspace's own resource group to use alert-backed mode.

### Optional

| Parameter | Default | Description |
|-----------|---------|-------------|
| `WorkspaceLocation` | RG region | Workspace region (e.g., `northeurope`). In the portal, **Create workspace: Yes** uses **Region**. With **No**, enter a workspace region only if it differs. See [Cross-Region / Cross-RG](#cross-region--cross-rg). |
| `WorkspaceResourceGroup` | deployment RG | Set if workspace is in a different RG. Changes what gets deployed -- see [Cross-Region / Cross-RG](#cross-region--cross-rg) |
| `DeployNewWorkspace` | `false` | `false` requires the workspace to exist and fails on a misspelled name before anything is created. `true` creates `WorkspaceName` when it does not exist yet; an existing workspace of that name is left as it is: the workspace resource states no settings, and a live check found tags, pricing tier, retention, daily cap and feature flags unchanged after redeploying. Ignored when `WorkspaceResourceGroup` is not the deployment RG. With `true`, an existing workspace in a region other than `WorkspaceLocation` fails with `InvalidResourceLocation` and nothing is created -- set `WorkspaceLocation` to its region. |
| `SentinelRoleLevel` | `Responder` | `Responder` (least-privilege) or `Contributor`. Does not apply to the Import identity while `EnableIoCEnrichment` is `true`: it gets Contributor so it can add entities. Sync stays on this role |
| `PollingIntervalMinutes` | `5` | Polling interval (1-60) for Sync and for minute-based Import. Also sets the floor of the import lookback |
| `ImportDailyHour` | `Keep` | Keep a supported daily Import schedule. Select `Off` for minute polling or `0` to `23` for a new daily hour |
| `ImportTimeZone` | `GMT Standard Time` | Windows time zone for a newly selected Import hour. The default follows UK local time |
| `InitialLookbackMinutes` | `600` | First-run lookback in minutes, 10 to 10080. Daily Import uses at least 1515. |
| `ImportOpen` | `true` | Import OPEN alarms |
| `ImportOnHold` | `false` | Import ON HOLD alarms (INVESTIGATING, PENDING_INFO, LEGAL_REVIEW, VENDOR_ASSESSMENT). In `AlertBacked` mode they also open incidents |
| `ImportClosed` | `false` | Import closed alarms (RESOLVED, FALSE_POSITIVE, DUPLICATE, PROCESSED_INTERNALLY, MITIGATED, NOT_APPLICABLE). In `AlertBacked` mode they arrive only in `SOCRadar_Alarms_CL`, never as incidents |
| `ImportAllStatuses` | `false` | The portal form selects **All** by default. `true` imports all statuses without sending a status filter |
| `IncidentMode` | `AlertBacked` | `AlertBacked` writes the alarms to `SOCRadar_Alarms_CL` and a scheduled analytics rule raises one alert and one incident per alarm, which is what makes them show up in the Microsoft Defender portal. `Direct` creates the incidents from the import Logic App; they never reach the Defender portal, and it is the only value that works when the workspace is in another resource group -- see [Incident mode](#incident-mode) |
| `MaskSensitiveData` | `false` | `true` stores passwords, card numbers, CVV and tokens as `********`. `AlertBacked` only -- see [Masking sensitive data](#masking-sensitive-data) |
| `SyncSeverity` | `true` | Push the Microsoft Sentinel severity back to SOCRadar on close. Raise-only, a severity is never lowered -- see [Severity write-back](#severity-write-back) |
| `EnableIoCEnrichment` | `true` | **Extract entities** adds IP, domain and URL entities to Direct incidents through bookmarks. Defender compatible rules map entities automatically (see [IoC Entity Enrichment](#ioc-entity-enrichment)) |
| `EnableAuditLogging` | `true` | Writes audit events to `SOCRadarAuditLog_CL` |
| `EnableCredentialRule` | `true` | `AlertBacked` only. `false` switches off the rule that raises an incident for every credential and botnet alarm; those alarms get no incident from any rule -- see [The five rules](#the-five-rules) |
| `DeploySampleAutomationRules` | `false` | `AlertBacked` only. `true` adds two example automation rules to copy from -- see [Sample automation rules](#sample-automation-rules) |
| `EnableAlarmsTable` | `true` | Stores alarm fields in `SOCRadar_Alarms_CL`. The workbook and three of the five hunting queries need it. Forced on by `IncidentMode=AlertBacked` |
| `EnableWorkbook` | `true` | Deploys the SOCRadar Dashboard workbook. Needs `EnableAlarmsTable=true` -- with the table off, the workbook is skipped even when this is `true` |
| `TableRetentionDays` | `365` | Retention for custom tables (30-730) |

For example, select `12` to run Import from 12:00 to 12:55 in the selected time zone.
The portal form defaults to **All**. The ARM template parameter defaults select **Open** only. Clear **All** to see the individual choices, with **Open** selected. Select at least one status. All severities are imported.
A partial status selection is sent as repeated parameters (`status=OPEN&status=ON_HOLD`). If SOCRadar returns a known status you did not select, that alarm is skipped, the rest of the page is imported, and the run ends Failed without moving the checkpoint. An unknown or empty severity is kept and marked as unrecognised in the audit message. `is_success=false` also fails the run.
If SOCRadar returns an unknown status or an empty status string, AlertBacked stores the alarm without opening an incident, while Direct creates a Closed incident classified as Undetermined. An alarm with a missing or null status is imported even when Open is not selected, treated as OPEN in both modes, and marked as not recognised in the audit message when audit logging is enabled.
When you redeploy from the form, clear **All** and reselect your previous statuses if you used a narrower filter. After redeployment, On hold alarms can also open incidents in AlertBacked mode.
An alarm that was outside the filter and later enters the selection (for example, it moves to On hold) arrives only through the daily five-day rescan.
If the daily window always ends before 09:00 UTC, the five-day rescan does not run.
`Keep` preserves once-a-day schedules (Day/1 with one hour, or every 24 hours), including the start time and time zone. Minute slots
must be at least five minutes apart. To fix the minute of the hour, set `minutes` or `startTime`,
since Azure chooses the minute when both are omitted and may change it on redeployment.
A first install, minute polling, or an unsupported schedule uses
`PollingIntervalMinutes`. An explicit `Off` or hour overrides the schedule.
With `Keep`, the identity deploying the template needs `Microsoft.Logic/workflows/read`
in the Import resource group.

## Existing installations

Every deployment enables both Import and Sync Logic Apps, even if you disabled them previously.
Review their state after upgrading.
Before redeploying, disable Import and wait for pending incidents, as in the [update steps](docs/setup-guide.md#70-before-and-after-updating-an-existing-deployment).

**`IncidentMode` now defaults to `AlertBacked`.** Redeploying an install that ran `Direct` without
setting the parameter switches it: the first import reads the window once more and every alarm in
it gets a second, rule-created incident. That window starts at the last checkpoint (minus 15
minutes, and never less than 60 minutes), so an install that has been polling normally re-reads
only the last hour: in a measured upgrade in place, nothing was re-read and no extra incident
appeared. The daily rescan is wider: the first run after 09:00 UTC reads 5 days back, and an alarm
that `Direct` imported has no `alarm-<id>` row, so within that 5 days it gets a second,
rule-created incident, once; close the old one. Alarms older than 5 days keep their existing
incident and get no second one. To keep the previous behaviour, pass `IncidentMode=Direct` explicitly. See
[Incident mode](#incident-mode).

Deployments made before `DeployNewWorkspace` existed stated a pricing tier on the workspace
resource, and a template overwrites every field it states. If the target workspace was on a
**commitment tier**, that deployment reset it to `PerGB2018` (pay-as-you-go).

Check the current tier:

```bash
az monitor log-analytics workspace show -g <resource-group> -n <workspace> \
  --query "{sku:sku.name, lastSkuUpdate:sku.lastSkuUpdate}" -o json
```

If `lastSkuUpdate` lines up with when you first deployed this integration and the tier isn't
the one you picked, reset your commitment tier from **Log Analytics workspaces > Usage and
estimated costs > Pricing tier**. The current template states no workspace-level settings at
all, so redeploying or upgrading an existing install -- with `DeployNewWorkspace` `true` or
`false` -- cannot change its pricing tier, retention or daily cap; a mutation test against a
live workspace (non-default 90-day retention, `DeployNewWorkspace=true`) confirmed both the
retention and `sku.lastSkuUpdate` came back untouched after redeploying.

Upgrading also resets the import window once. The checkpoint lives in a storage account named
after the resource group and workspace, so an upgrade in place reuses the same account and keeps
the checkpoint; a deployment into a *different* resource group starts with an empty one and the
first run falls back to `InitialLookbackMinutes`. Alarms that `Direct` imported earlier have no
`alarm-<id>` row, so the de-duplication of `AlertBacked` does not recognise them: an alarm that
falls inside a wider import window (see the daily rescan under
[Import window and de-duplication](#import-window-and-de-duplication)) is ingested again and the
rule opens a second incident. Close the old one.

Upgrading from v1.0.0 also turns the severity write-back back on: `SyncSeverity` now defaults
to `true`, which restores v1.0.0's always-write behaviour with one difference, the raise-only
guard, so a SOCRadar CRITICAL alarm is never lowered to High. Pass `SyncSeverity=false` on the
upgrade if you had turned it off.

### Check that the upgrade worked

Nothing on the SOCRadar side reports back, so the evidence is in your portal:

| What | Where | Expected |
|---|---|---|
| Deployment | Resource group > **Deployments** | `Succeeded`, about a minute |
| Logic Apps | `SOCRadar-Alarm-Import` and `SOCRadar-Alarm-Sync` | **Enabled**; **Run history** shows `Succeeded` runs on the configured schedule |
| Rules | Microsoft Sentinel > **Analytics** | Five `SOCRadar - ...` rules, **Enabled** |
| Data | **Logs** > `SOCRadar_Alarms_CL` | New workspace, default minute polling: first rows appear about 10 minutes after Create |
| Incident | Microsoft Sentinel or Microsoft Defender incident list | New workspace, default minute polling: first incidents appear about 30 to 40 minutes after Create. Allow 20 to 30 minutes after the alarm is imported. Daily mode waits for its scheduled window before importing. In Defender, reset the Priority score filter first (see [Microsoft Defender portal](#microsoft-defender-portal)) |
| Workbook | **SOCRadar Dashboard** | Alarm counts, incident numbers, sync status |

A `401` in the Import run history means the key does not belong to this company; `402` means no
credit, an inactive key or an invalid key (see [Check that it worked](#check-that-it-worked)).

Status write-back keeps working in `AlertBacked`: in the measured upgrade, four incidents closed
in Sentinel produced four `200` responses from SOCRadar and four `Synced` labels. Closing from the
Defender portal goes the same way. A closed SOCRadar incident that still has no `Synced` label
after 30 minutes raises the `SOCRadarUnsyncedClosedIncident` rule (see [Analytic Rules](#analytic-rules)).

## Rotating the API key

No redeployment needed. The key is the `SocradarApiKey` parameter of the two Logic Apps
(`SOCRadar-Alarm-Import`, `SOCRadar-Alarm-Sync`); there is no Key Vault or connection behind it.
Change it in both.

### Azure portal

1. Open the Logic App: **Resource groups > your resource group > SOCRadar-Alarm-Import**.
2. In the left menu, under **Development Tools**, open **Logic app code view**.
3. Press `Cmd+F` / `Ctrl+F` and search for this exact text, quotes and braces included:
   ```
   "SocradarApiKey": {}
   ```
   It matches once, in the top-level `"parameters"` block near the end of the file. A search for
   `SocradarApiKey` alone also hits the places that use the key; leave those as they are.
4. Put the new key in it:
   ```json
   "SocradarApiKey": {"value": "<new key>"},
   ```
5. Click **Save**. The portal confirms *Successfully saved workflow*.
6. The line goes back to `{}`. That is expected: the portal never shows a stored key, and saving
   without touching the line keeps the old key.
7. Repeat steps 1-6 for `SOCRadar-Alarm-Sync`.

### Check that it worked

The next scheduled run uses the new key. To not wait, open the Logic App **Overview** and use
**Run trigger**. Open the run
under **Run history**: a run that was already in progress finishes with the old key. HTTP 401
means the key does not belong to this company, 402 means no credit, an inactive key or an invalid
key. Every action that sends the key has its inputs hidden in run history. Alarm data remains
visible; restrict access to the Logic Apps and workspace to authorized users.
Nothing runs while a Logic App is **Disabled**.

If you installed the IoC Enrichment playbook, it has its own `SocradarApiKey` (and an optional
`SocradarIocApiKey`); change them the same way.

### Azure CLI

Same result without the portal. Logic App `PATCH` does not accept the parameter and
`az logic workflow update` has no parameter option, so read the Logic App, change the one value
and `PUT` it back. Run it once per Logic App:

```bash
RG=<resource-group>; NAME=SOCRadar-Alarm-Import   # then SOCRadar-Alarm-Sync
read -rs NEWKEY; export NEWKEY
URI="https://management.azure.com$(az logic workflow show -g $RG -n $NAME --query id -o tsv)?api-version=2019-05-01"
az rest --method GET --uri "$URI" > /tmp/wf.json
python3 - <<'PY' > /tmp/body.json
import json, os
w = json.load(open("/tmp/wf.json")); p = w["properties"]
p["parameters"]["SocradarApiKey"] = {"value": os.environ["NEWKEY"]}
print(json.dumps({"location": w["location"], "tags": w.get("tags"), "identity": w["identity"],
                  "properties": {"state": p["state"], "definition": p["definition"],
                                 "parameters": p["parameters"]}}))
PY
az rest --method PUT --uri "$URI" --body @/tmp/body.json --query properties.provisioningState -o tsv
rm -f /tmp/wf.json /tmp/body.json; unset NEWKEY
```

The script keeps the new key in `/tmp/body.json` until the last `rm`. Keep `identity` in the
body: the role assignments belong to that managed identity. The state (`Enabled` or `Disabled`)
is kept as it was.

## What Gets Deployed

- **SOCRadar-Alarm-Import** Logic App -- imports alarms as incidents
- **SOCRadar-Alarm-Sync** Logic App -- syncs closed incidents back
- **Checkpoint storage account** -- one Standard_LRS account with a single `ImportState` table
  holding one row per company, so the import knows where it left off. Shared-key access is
  disabled; the Logic App reads and writes it with its own managed identity
- **SOCRadar_Alarms_CL** custom table (optional)
- **SOCRadarAuditLog_CL** audit table (optional)
- **SOCRadar Dashboard** workbook (optional, needs the alarms table): alarms by severity, status and type, open and closed alarms (latest state per alarm), every alarm with its incident number, status and classification (alert-backed mode), and the sync status of SOCRadar incidents (closed incidents with and without the `Synced` label). The incident and sync panels read `SecurityAlert` and `SecurityIncident` and stay empty where those tables do not exist yet. The Workbooks page in the Defender portal shows data from the primary workspace only; if this workspace is secondary, query the tables with Advanced hunting instead.
- **Five hunting queries** under **Microsoft Sentinel > Hunting** (see [Hunting Queries](#hunting-queries))
- Data Collection Endpoint and Rules for custom tables
- **Workspace** -- when `DeployNewWorkspace=true` (not the default) and no workspace of that name exists in the deployment RG, with the subscription default tier; an existing one is left untouched
- **Microsoft Sentinel onboarding** -- applied whenever the workspace is in the deployment RG, new or existing
- Role assignments giving each Logic App identity least privilege: Log Analytics Reader,
  Monitoring Metrics Publisher on each DCR, Storage Table Data Contributor on the checkpoint
  account, and the Microsoft Sentinel role from `SentinelRoleLevel`
  (the template assigns Contributor to Import when `EnableIoCEnrichment=true`)

One deployment installs all of the above. The templates under `Playbooks/` exist for
environments that deploy the pieces separately -- see [below](#deploying-playbooks-separately-not-recommended).

## What the alarm table keeps

`SOCRadar_Alarms_CL` stores every field that the SOCRadar API returns. Which fields the API returns depends on permissions set in SOCRadar. Limit access to the workspace accordingly.

| Column | Holds |
|---|---|
| `AlarmPayload` | The full alarm object returned by the API |
| `Content` | The original `content` value |
| `AlarmDetails` | The full alarm object, including history, notes, response, assignees, and related entities and assets |
| `AlarmText` | The original `alarm_text` value |
| `ContentRemovedKeys` | Empty for new rows. Kept for existing workspace schemas and historical rows |
| `ContentTruncated` | Flags alarm fields over the 64 KB field limit |

Text that looks like a date inside a dynamic column (`Content`, `AlarmDetails`, `AlarmPayload`)
comes back in ISO 8601 form, for example `2026-12-22T10:00:00.0000000Z`.
`ContentTruncated` is true when a value is over the 64 KB field limit.
Alarms imported before an upgrade have empty `Content` and `AlarmDetails`.

```kusto
SOCRadar_Alarms_CL
| where TimeGenerated > ago(1d)
| project AlarmId, Title, Notes = AlarmDetails.notes, History = AlarmDetails.history, Description = Content.description, ContentTruncated
```

## Masking sensitive data

Set **Mask sensitive data** to **Yes** under **Additional features** (`MaskSensitiveData=true`) to keep secrets out of Azure. The data collection rule replaces them with `********` before anything is written, so the alarm and audit tables, and the incidents built from them, hold the masked value. The default is **No**, which leaves the data as it is. It works only in **Defender compatible** mode (`IncidentMode=AlertBacked`); with `Direct` the portal hides the option and an ARM deployment that sets it fails before anything is created.

**Masked in every alarm field with one of these names** (any letter case; `_`, `-` or a space between words), in the alarms table and in the audit log:

- passwords: `password`, `passwd`, `pwd`, also with `raw_`, `cred_`, `clear_text_`, `user_`, `new_` or `old_` in front
- cards: `card_number`, `card_no`, `credit_card`, `credit_card_number`, `cc_number`, `cvv`, `cvv2`, `cvc`, `cvc2`, `pin`, `pin_code`
- secrets: `secret`, `client_secret`, `secret_key`, `secret_access_key`, `token`, `access_token`, `refresh_token`, `auth_token`, `session_token`, `security_token`, `bearer_token`, `api_token`, `api_key`, `private_key`, `access_key`, `authorization`

**In free text** (the alarm text, URLs and other text values) masking is **best effort**: it catches labelled values such as `Password: x` or `CVV: 123`, secret query parameters and passwords in URLs, numbers that look like payment cards, and the CVV in `card|||cvv` or `card|month|year|cvv` lines.

**Not masked:** IP addresses, domains, URLs (apart from the secrets inside them), hashes (including password hashes such as `cred_password_sha256` and `cred_password_ntlm`), email addresses, user names, dates and alarm IDs.

Limits:

- A secret written without a label, in a table, or in another layout in free text is not recognised. Field names are matched whole: a longer name such as `db_password` or `next_token` is not. A password containing spaces can leave its tail behind.
- A masked token inside a link (for example a signed screenshot URL) makes that link stop working in Azure.
- It applies only to alarms written after you turn it on. Rows already in the workspace stay as they are.
- The original values stay in SOCRadar. Nothing is changed there.
- **Logic App run history is not masked.** It keeps the SOCRadar API responses as received, for anyone who can read the Logic App. Limit who has that access.
- With IoC extraction on, the import also sends the alarm text (base64 encoded, not masked) to the workspace as a Log Analytics query. If you have query auditing (`LAQueryLogs`) enabled, that text is kept there; set `EnableIoCEnrichment` to `false` if that is not acceptable.
- When you deploy the Alarms and Audit infrastructure templates separately, set `MaskSensitiveData` on both. Only the one-click template rejects it together with `Direct` mode.

## Incident Labels

Every imported incident carries these labels. Sync and the hunting queries read them, so they
are a contract, not decoration.

| Label | Example | Purpose |
|---|---|---|
| `SOCRadar` | `SOCRadar` | Marks the incident as ours. Sync only looks at incidents that have it |
| `SOCRadar-Alarm-<id>` | `SOCRadar-Alarm-<alarm id>` | The machine-readable alarm id Sync writes back against |
| alarm main type | `Domain` | From `alarm_type_details.alarm_main_type` |
| alarm sub type | `Impersonating Domain` | From `alarm_type_details.alarm_sub_type`, when the alarm has one |
| `SOCRadar-Severity-<LEVEL>` | `SOCRadar-Severity-CRITICAL` | The SOCRadar severity, which is what stops [Severity write-back](#severity-write-back) from lowering it |

Incidents imported as already closed carry a sixth label, `Synced` -- see
[Importing closed alarms](#importing-closed-alarms).

In `AlertBacked` mode the incidents carry only `SOCRadar`; an automation rule cannot set per-alarm
labels. The alarm id is on the incident's URL entity instead -- see [Incident mode](#incident-mode).

Sync reads the alarm id from `SOCRadar-Alarm-<id>`, falls back to parsing it out of the
incident title, and last to the incident's SOCRadar URL entity (`.../alarm-management?...&value=<id>`, or the older
`.../alarm/<id>`), so incidents created
before these labels existed, and alert-backed incidents, still sync. The obvious field
for this, `providerIncidentId`, cannot be used: Azure overwrites both it and `providerName` on
any incident created through the API, silently and without an error.

## Import window and de-duplication

**The window** decides how far back to ask SOCRadar for alarms. It comes from a checkpoint row
in the deployed storage table (`PartitionKey` = your company id, `RowKey` = `import`), stamped
with the time the run *started*:

- Without a checkpoint, minute polling uses `InitialLookbackMinutes` (600 by default). Daily
  Import uses at least 1515 minutes (25 hours and 15 minutes) and honors larger values.
- Otherwise the gap since the last successful run, plus 15 minutes of overlap, with a floor of
  `max(PollingIntervalMinutes x 6, 60)` minutes and a ceiling of 7 days.
- The first run at or after 09:00 UTC each day, when the last run was before 09:00 UTC, reads at
  least the last 5 days (7200 minutes) once, so an alarm that reached SOCRadar late is still
  picked up. Nothing exposes it as a parameter. Measured: a checkpoint rewound 3 days gave a 7200
  minute window, not 4335.
- The row is written only after the run has read every page. A run that dies halfway leaves the
  window where it was, so nothing is skipped.
- On a fresh deployment the first write can fail while the role assignment propagates. That is
  recorded in the run history and is not fatal: the window stays on the fallback and the next
  run writes the row.
- Cost is negligible -- a handful of rows a day in a Standard_LRS table.

**De-duplication** decides whether an alarm already has an incident. Before importing, the run
lists every `[SOCRadar]`-titled incident in the workspace and skips any alarm whose id is
already there, which is what makes a widened window harmless. In `Direct` mode the run imports
nothing while that list was cut short, because the check would be blind and the 5-day rescan
would then import twice. In `AlertBacked` the check is the `alarm-<id>` row (see
[Incident mode](#incident-mode)).

Earlier versions derived the window from the newest existing incident's title. That coupled the
window to the incident list, so a workspace whose incidents had been cleaned up would re-import
from scratch.

## Incident mode

`IncidentMode` decides who creates the incident. The default is `AlertBacked`.

**`Direct`** is what the sections above describe: the import Logic App creates one incident per
alarm through the Microsoft Sentinel API. Those incidents do not appear in the Microsoft Defender
portal's unified queue, which only lists incidents backed by an alert (per Microsoft documentation; measured on
this product only for `AlertBacked`).

**`AlertBacked`** (default) makes the import write each alarm to `SOCRadar_Alarms_CL` and nothing else. A
set of five scheduled analytics rules (every 10 minutes, deployed with this mode) raises one
alert per row, and Microsoft Sentinel -- or Microsoft Defender XDR, when the workspace is
onboarded to it -- creates the incident. An automation rule adds the `SOCRadar` label so Sync
finds them.

### The five rules

Each alarm goes to exactly one rule, chosen by its SOCRadar type (main type and sub type
together; the same sub type exists under two main types). Every rule has its own entities and
custom details, so an analyst or an automation rule can act on what matters for that kind of
alarm.

| Rule | Takes | Entities (after the alarm link) | Custom details (next to the shared set) | MITRE |
|---|---|---|---|---|
| `SOCRadar - Lookalike and phishing domain` | Impersonating Domain, Phishing Domain state changes | phishing domain (DNS), its IP | `SuspiciousDomain`, `SuspiciousIp`, `PhishingScore`, `PhishingKeyword` | ResourceDevelopment, InitialAccess |
| `SOCRadar - Credential exposure` | stolen credentials on dark web bot markets, botnet, blackmarket botnet | machine name (Host), device IP | `CredentialOrigin`, `HasMachineInfo`, `MachineName`, `DeviceIp`, `DeviceCountry`, `MalwareFamily`, `AssetMatch` | CredentialAccess |
| `SOCRadar - Data leak and PII exposure` | code repository, dark web, IM platform, public storage, PII, malware analysis service | the leak location (URL) | `LeakChannel`, `LeakSource`, `LeakUrl`, `AttackType`, `MatchedAsset` | Reconnaissance, Exfiltration |
| `SOCRadar - Vulnerability and CVE` | vulnerability monitoring and vulnerability intelligence | affected IP, affected domain | `CveId`, `CvssScore`, `AffectedSoftware`, `AffectedIp`, `AffectedDomain` | Reconnaissance, InitialAccess |
| `SOCRadar - Other alarms` | everything else, including any type SOCRadar adds later | first IP and URL found in the alarm, the phishing domain if the text names one | `SuspiciousDomain` | by main type, see below (Reconnaissance when the type is unknown) |

The shared custom details are `AlarmId`, `AlarmMainType`, `AlarmSubType`, `SocradarSeverity`,
`AlarmStatus`, `AlarmCategory` (which rule took it) and `MonitoredAsset` (your asset or brand
label from the alarm; never an entity, except on vulnerability alarms where the affected asset
is what has to be fixed). Severity comes from SOCRadar for every rule. VIP alarms have no rule of
their own: SOCRadar's alarm data held none to base one on, so they fall into `Other alarms`.

This README does not list the sub types under each main type: there are many of them, and this
repository is public. Customers can see every main type and sub type in the SOCRadar platform,
under **Alarm Management**.

`Other alarms` takes many main types, so its tactics come from the alarm: the query adds an
`AlarmTactics` column and the rule passes it to the alert (`alertTacticsColumnName`). The rule
itself also lists a fallback set (Reconnaissance, ResourceDevelopment, InitialAccess,
CredentialAccess, Exfiltration), used when the column is empty. Same list as the SOCRadar
Sentinel Push solution.

| Main type | Tactics |
|---|---|
| Attack Surface Management, Executive Protection, Industry Attacks Monitoring, Internet Asset Inventory Monitoring, VIP Protection, any type not listed here | Reconnaissance |
| Botnet, Deep&Dark Web Monitoring (sub types no typed rule takes) | CredentialAccess |
| Configuration Weakness, Fraud Protection, Supply Chain Intelligence | InitialAccess |
| Brand Protection, Domain, Phishing Domain (sub types no typed rule takes) | ResourceDevelopment, InitialAccess |
| Surface Web Monitoring | Reconnaissance, Exfiltration |
| Threat Hunting | InitialAccess, CommandAndControl |

The credential rule is the largest by volume. `EnableCredentialRule=false` switches it off: those
alarms stay in `SOCRadar_Alarms_CL` (hunting queries and the workbook still see them) but get no
incident, and no other rule picks them up. Rule names, severity, tactics and the rest can be
edited in Microsoft Sentinel; a redeploy overwrites those edits.

### Sample automation rules

`DeploySampleAutomationRules=true` (default `false`, `AlertBacked` only) adds two example
automation rules to copy from:

| Rule | Runs on | Does |
|---|---|---|
| `SOCRadar sample - phishing incidents: label and raise severity` | incidents of the phishing rule | adds the label `SOCRadar-Phishing`, sets severity High |
| `SOCRadar sample - incidents with a suspicious domain: label` | incidents whose alert has a `SuspiciousDomain` custom detail | adds the label `SOCRadar-SuspiciousDomain` |

Neither adds the `SOCRadar` label: the labeling rule (order 1) does that and Sync depends on it.

Notes from deploying these on a live workspace:

- A custom-detail condition has to be a `PropertyArray` condition, not a plain property condition
  (`Property 'IncidentCustomDetailsKey' can only be used as a nested condition in a condition of type
  'PropertyArray'`). `IncidentCustomDetailsKey` goes in an array of type `CustomDetails`,
  `IncidentCustomDetailsValue` in an array of type `CustomDetailValues`, and the platform rejects the
  key inside a values condition. A condition on a value therefore cannot name the detail it belongs to.
  A value-only condition (`CustomDetailValues`, `Contains`) did not match in a live test, even though
  one of the alert's custom detail values contained the text, so the samples use the key condition.
- To branch on a specific rule, use the rule id (`IncidentRelatedAnalyticRuleIds`) as the first sample does:
  one rule is one alarm type.

Incident descriptions display the Content fields the API returns, including nested values, within the 5000-byte description limit. When the alarm table is installed, the description ends with the Log Analytics query that returns the full alarm.

### Microsoft Defender portal

Microsoft ends the Microsoft Sentinel experience in the Azure portal on 31 March 2027; after
that date workspaces are managed only in the Microsoft Defender portal. A workspace opened in
the Defender portal lists incidents backed by an alert. Incidents created through the API or by a
Logic App are not synced to it (per Microsoft documentation; measured on this product only for `AlertBacked`),
and after that date they have no portal to be seen in.

| | `AlertBacked` | `Direct` |
|---|---|---|
| Incident in the Defender queue | yes (provider shown as Microsoft XDR) | no |
| Incident in the Azure portal | yes | yes, until 31 March 2027 |
| Entities (alarm link, IP, phishing domain, URL) | on the alert, filled when the incident is created | bookmark based, Azure portal only |
| Custom details (`AlarmId`, `AlarmMainType`, `AlarmSubType`, `SocradarSeverity`, `AlarmStatus`, `SuspiciousDomain`, `MonitoredAsset`) | on the alert, usable in automation rules | none |
| Incident delay after the alarm is imported | typically 20 to 30 minutes, measured 19 to 30 (the rule waits 12 minutes) | within the polling interval |
| Description | plain text (Defender shows it raw) | markdown |

Measured on a workspace connected to Defender: an incident closed in the Defender portal
reached Microsoft Sentinel in about 6 seconds, and Sync wrote the closure back to SOCRadar and put the `Synced`
label on the incident. Defender may rename an incident when its correlation merges alerts.

Finding the incident in Defender:

- The workspace has to be connected to the Defender portal. Microsoft documents automatic
  onboarding for new Microsoft Sentinel customers set up by a subscription Owner or User Access
  Administrator. In our tenant, which was already onboarded, a workspace created by this template
  also showed up as a secondary workspace without a manual step. If it is not listed, connect it
  in **System > Settings > Microsoft Sentinel > Workspaces**.
- On the incident in the Azure portal, **Investigate in Microsoft Defender XDR** opens the same
  incident as a case in Defender. In the Defender **Cases** list, search for the alarm id; the
  list is sorted by priority, so a new incident is not necessarily at the top.
- The alarm text is on the alert: open the case, then **Alerts**, then the alert. The side panel
  lists the custom details; **Open alert page** shows the full description under **What happened**.
- Automation rules, including the samples, are under **Microsoft Sentinel > Configuration >
  Automation** in the Defender portal (per Microsoft documentation; not measured on this product).

#### Example incident and alert fields

An `AlertBacked` incident in Microsoft Sentinel. The description begins with the alarm's main
type, sub type, severity and status. The entities come from the alarm. Identifying values are
blurred. Newer versions show more alarm fields in the description.

![SOCRadar incident in Microsoft Sentinel](docs/images/example-incident.png)

The alert fields in **Logs** for several alarms: main type, sub type, the rule that took the
alarm, the SOCRadar severity and the alert severity it maps to. The values are blurred.

![SOCRadar alert fields in Logs](docs/images/example-alert-fields.png)

#### Viewing incidents in Microsoft Defender

The Cases or Incidents list may open with a **Priority score** filter of 15 to 100. SOCRadar
incidents are scored Low (measured 4 and 5), so that filter shows no case. Click **Reset all** or
include **Low priority** in the filter, then search for `SOCRadar`. To keep the view, save the
filter with **Filter set > Save**.

Defender scores an incident partly from its MITRE tactics and techniques, so every rule,
`Other alarms` included, carries both. Measured on 6 synthetic `Other alarms` alerts (6 Nov 2026,
workspace connected to Defender): with tactics only, 5 of 6 incidents scored 1 and one scored 0; with
tactics and techniques, 5 of 6 scored 2 to 4 (Threat Hunting stayed at 1), all in the Low band (below
15). The
score is Defender's own and not documented, so read these numbers as one measurement.

A rule's own `techniques` do not reach the incident when the rule uses a tactics column, so
`Other alarms` maps the techniques per alarm as well (`AlarmTechniques`, passed with
`alertDynamicProperties`); the rule still lists its fallback techniques. `AlarmTechniques` has to be
a JSON array string such as `'["T1555","T1056"]'`: a comma list leaves the alert's `Techniques`
silently empty.

What is different in `AlertBacked`:

- The alarms table is deployed whatever `EnableAlarmsTable` says, and the workspace has to be in
  the deployment resource group: the table is never created cross-RG and the rule fails to
  deploy without it.
- De-duplication is an `alarm-<id>` row per ingested alarm in the checkpoint table, not the
  incident list. The rows stay (one per alarm ever ingested) and cost next to nothing.
- In minute mode, Import writes at most `48 / (10 / PollingIntervalMinutes + 1)` new alarms per run
  (16 at the default 5 minutes). Daily mode also caps each run at 16. Import holds the checkpoint
  when it hits the cap, so a backlog drains
  over the following runs instead of landing in one rule run. The reason is a documented
  platform limit: a rule run with more than 50 customised values drops every customised title
  and severity for that run (a 58-row run kept them in our test, so read the cap as a guard,
  not as the edge). The rule runs every 10 minutes over rows that are at least 12 minutes old, so the cap keeps
  the rows that become eligible in one run under that. A run that still exceeds the limit gets the rule's default name and Medium severity;
  the alarm id is on the incident's URL entity either way, which is what Sync uses.
- Each alarm is written once and the incident is Microsoft Sentinel's to create. If the platform
  skips a rule run (seen once on a fresh test workspace, for about 25 minutes: alerts written, no
  incidents), those alarms are not re-alerted and never get an incident. `Direct` has no such
  dependency.
- Incident title `[SOCRadar] #<id> - <title>`; severity mapped as in Direct mode (CRITICAL/HIGH ->
  High, MEDIUM -> Medium, everything else -> Low); label `SOCRadar` only. The description is a
  report of plain "Field: value" lines. Content comes from the fields of
  SOCRadar_Alarms_CL.Content, followed by selected alarm fields without duplicates. Shorter
  fields come first within each group. Lists use commas, object fields use semicolons, and
  object lists use slashes. Values deeper than one object level retain JSON when needed.
  Line breaks are preserved. The 5000-byte
  budget reserves a `SOCRadar severity: <LEVEL>`
  line, then the link to the alarm. These incidents carry no `SOCRadar-Severity-*` label, so Sync
  reads the level from that line and severity write-back behaves as in Direct mode; editing the
  line away only switches the write-back off for that incident.
- The import extracts the first IPv4, domain and URL indicator from the alarm text and content
  (the same regex technique Direct mode uses for its bookmark enrichment) and writes them to the row. The
  catch-all rule maps the IP and the URL from them (a SOCRadar platform link is dropped, it is not an
  indicator); the typed rules read their own fields from the alarm instead (see
  [The five rules](#the-five-rules)). The domain is different: the first regex domain is alphabetical and on lookalike
  alarms it is often a name server, so the DNS entity is the phishing domain instead
  (`SuspiciousDomain`, read from the `Phishing Domain:` line of the alarm text, falling back to
  the `phishing_domain` payload key; empty for alarm types that have none). The customer's own
  brand (`alarm_asset`) is never an entity; it is the `MonitoredAsset` custom detail, next to
  `SuspiciousDomain`, so an automation rule can branch on them. An `AlertBacked` incident's
  Entities tab is populated the same run the incident is created. Together with `AlarmUrl` a rule
  has 2 to 4 entity mappings; a live deploy measured the platform ceiling at 5 (not the 10
  originally assumed), so this is one indicator per type, not three. This extraction always runs in `AlertBacked` mode and
  does not check `EnableIoCEnrichment` -- that parameter only gates Direct mode's bookmark-based
  enrichment (which needs the elevated Contributor role); the alert-backed path maps entities
  through the rule itself and needs no such elevation, only one extra Log Analytics query per
  alarm. Incident grouping keys off the `AlarmId` custom detail rather than an entity, so two
  different alarms that happen to share an IoC indicator do not merge into one incident.
- One alert per alarm, best effort. The platform runs a rule's query about 6 minutes behind the
  clock, so the rule runs every 10 minutes, only considers a row once it is 12 minutes old, and
  drops alarms that already have an alert (it reads `SecurityAlert` for the `AlarmId` custom
  detail). In the live test a closed incident was not followed by a second one for the same
  alarm. If the previous alert is ever not visible yet, the duplicate alert joins the same
  incident (grouping is by `AlarmId`). The cost is delay: in the live test an incident showed up
  20 to 30 minutes after the import (measured 19 to 30), not 3 to 11. An
  alarm stays eligible for a day after it is written; if the rule does not run for longer than
  that, the alarm never gets an alert.
- Redeploying while imported open alarms still wait for their incident can open two incidents for each; see the [update steps](docs/setup-guide.md#70-before-and-after-updating-an-existing-deployment).
- Upgrading a single-rule `AlertBacked` install to the five rules: the old rule keeps its id and
  becomes `Other alarms` (and now carries MITRE tactics; a redeploy updates the rule in place); four new rules are added next to it, and the labeling automation rule
  now lists all five. An alarm the old rule alerted in its last run before the redeploy can be
  alerted once more by its new typed rule if that rule's first run comes before the first alert
  is readable (up to about 10 minutes; not measured on an upgrade), which opens a second incident.
  Close it. Rows written before the upgrade lack the payload keys the typed rules read (the
  alarms DCR keeps them from the redeploy on), so for at most a day their typed entities and
  custom details are empty. Older versions: the rule is updated in place and
  skips alarms whose earlier alert carries the `AlarmId` custom detail. An alarm the old rule
  alerted moments before the redeploy may still be alerted once more, and if its first incident
  was already closed that opens a second one. Not measured; close it, Sync handles both.
- Measured on a workspace connected to Microsoft Defender XDR: the incident kept the
  `[SOCRadar] #<id>` title and the description, so Sync found the alarm and the severity line.
  Defender can rename an incident when its correlation merges alerts; then Sync falls back to the
  URL entity, and if the severity line is also absent that incident's severity is not written
  back.
- With **All** selected, AlertBacked imports every status into the alarms table and opens incidents for OPEN and On hold alarms.
- The IoC entity enrichment reaches these incidents on the next import run, through the same
  title match it uses for Direct incidents.
- In minute mode, `PollingIntervalMinutes` below 5 lowers the per-run cap (4 at 1 minute) rather than the
  rule interval, which cannot go below 5.

Switching an existing install from `Direct` to `AlertBacked` re-ingests the alarms in the import
window once (the window starts at the last checkpoint, at least 60 minutes back; the `alarm-<id>`
rows that de-duplicate `AlertBacked` do not exist yet), and every alarm in it gets a second,
rule-created incident; close the old ones. Measured with all five alarms re-read: one alert per
alarm (the `Direct` install had already written its own row to `SOCRadar_Alarms_CL`; the rule
still raised a single alert per alarm), and Sync closed both incidents of an alarm with one
status write each, both accepted.

Switching back to `Direct` (redeploy in place with `IncidentMode=Direct`) switches the five rules
and the labeling automation rule off; they stay deployed, because an incremental deployment never
removes a resource. Measured on a live redeploy: all five rules `enabled=false` and the
automation rule `isEnabled=false`, and the next import run created its incident from the Logic
App alone. Incidents the rules had already raised stay. The rules are redeployed only where the
alarms table exists: a `Direct` redeploy with `EnableAlarmsTable=false` leaves them as they were,
so switch them off in the portal.

## Importing closed alarms

Selecting On hold also imports active alarms in
INVESTIGATING, PENDING_INFO, LEGAL_REVIEW or VENDOR_ASSESSMENT. In both incident modes they
can create active incidents. In Direct mode, **All** imports On hold alarms as Closed with classification Undetermined unless **On hold** is also selected. Defender compatible stores imported closed alarms in the alarms table without opening incidents, while Direct creates already-closed incidents with the classification mapped from each alarm's status:

| SOCRadar status | Microsoft Sentinel classification | Classification reason |
|---|---|---|
| `FALSE_POSITIVE` | `FalsePositive` | `InaccurateData` |
| `MITIGATED` | `BenignPositive` | `SuspiciousButExpected` |
| `RESOLVED` | `TruePositive` | `SuspiciousActivity` |
| other closed statuses | `Undetermined` | none |

These incidents are labelled `Synced` at creation so Sync leaves them alone. Without that label
Sync would treat them as analyst closures and write a status back for a closure SOCRadar itself
reported -- and an alarm that landed on `Undetermined` would come back as `RESOLVED`.

## Severity write-back

Sync writes the mapped status back to SOCRadar for eligible closed, unsynced incidents. The **severity** is a
separate write, governed by `SyncSeverity` (default `true`, set `false` to never write it).

The two scales do not line up: Microsoft Sentinel's highest severity is High, SOCRadar's is
CRITICAL. Closing a CRITICAL alarm in Microsoft Sentinel used to push High back and permanently
lower the alarm, with no way to undo it. That is why the write is guarded.

With `SyncSeverity=true` the write can only ever raise a severity:

| SOCRadar alarm | Incident closed as | Written back |
|---|---|---|
| CRITICAL | High / Medium / Low | no -- never lowered |
| HIGH | Medium / Low | no |
| HIGH | High | no -- already equal |
| MEDIUM | High | yes |
| LOW | Medium / High | yes |
| INFO | Low / Medium / High | yes |
| any | Informational | no -- never written back |
| unrecognised severity label | anything | no -- severity is skipped |

Five levels are recognised: CRITICAL, HIGH, MEDIUM, LOW and INFO. Levels outside those five
carry no rank, so severity write-back is skipped.

Note that on the way in, an INFO alarm becomes a **Low** incident: the import maps CRITICAL and
HIGH to High, MEDIUM to Medium, and everything else to Low. Microsoft Sentinel's Informational
is not used.

The status mapping in the other direction is fixed:

| Microsoft Sentinel classification | SOCRadar status |
|---|---|
| `FalsePositive` | `9` FALSE_POSITIVE |
| `BenignPositive` | `12` MITIGATED |
| `TruePositive` | `2` RESOLVED |
| `Undetermined` | `2` RESOLVED |

## IoC Entity Enrichment

Microsoft Sentinel's incident API accepts no entities directly, so an incident's **Entities** tab
is fed only by alerts and bookmarks. With **Extract entities** enabled (`EnableIoCEnrichment=true` by default),
the import playbook extracts IPv4, domain and URL indicators from the alarm in Direct mode,
writes them to a bookmark with entity mappings, and relates that bookmark to the incident.
Defender compatible analytics rules map entities automatically.

- Up to 100 deduplicated indicators per incident; hashes are not extracted; `socradar.com` and
  filename-like values are excluded.
- Bookmark write needs **Microsoft Sentinel Contributor**, which Responder does not include --
  the template assigns Contributor to the import identity when this is `true`.
- Entities can take a few minutes to appear after the incident is created.
- Enrichment failures never block the import -- the incident and audit log are unaffected.

Set `EnableIoCEnrichment=false` to assign the import identity the selected `SentinelRoleLevel`
(Responder by default). After an in-place change from Contributor to Responder, review the
identity's existing workspace role assignments and remove the previous Contributor assignment
if it is no longer needed. Incremental deployment retains existing role assignments.

## Role Selection

Logic Apps run with Managed Identity:

- **Responder** (default) -- enough for create / update / close / classify.
- **Contributor** -- only if you rely on automation rules that need elevated access.

`SentinelRoleLevel` does not apply to the import identity while `EnableIoCEnrichment` is true --
see [IoC Entity Enrichment](#ioc-entity-enrichment).

## Deploying Playbooks Separately (not recommended)

Use the one-click template above for new installs. The templates under `Playbooks/` are kept
for existing separated deployments:

- The standalone Import playbook has the same IoC entity enrichment as the combined template
  (`EnableIoCEnrichment`, default `true`) -- see [IoC Entity Enrichment](#ioc-entity-enrichment).
  Its identity is raised to Contributor the same way. Set `EnableIoCEnrichment=false` if you
  want it to stay on `SentinelRoleLevel`.
- It deploys its own checkpoint storage account. The name is derived from the resource group
  and the workspace, so an import playbook deployed into the same resource group as a combined
  install shares that install's account and checkpoint row; deployed into another resource
  group it keeps its own.
- If you enable the custom tables but leave `AlarmsDcrResourceId` / `AuditDcrResourceId` empty,
  the deployment still succeeds while every ingestion call returns 403 and the tables stay
  silently empty.
- `IncidentMode=AlertBacked` works here too, but the analytics rule it deploys needs
  `SOCRadar_Alarms_CL` to exist already: deploy `SOCRadar-Alarms-Infrastructure` first and pass
  its outputs, as below.

If you still deploy them separately, deploy the infrastructure templates first and pass their
DCR resource ID outputs into the import playbook:

```bash
az deployment group create -g <resource-group> \
  --template-file Playbooks/SOCRadar-Alarms-Infrastructure/azuredeploy.json \
  --parameters WorkspaceName=<workspace> WorkspaceLocation=<region>
# take alarmsDcrId from the deployment output

az deployment group create -g <resource-group> \
  --template-file Playbooks/SOCRadar-Alarm-Import/azuredeploy.json \
  --parameters WorkspaceName=<workspace> SocradarApiKey=<key> CompanyId=<id> \
               EnableAlarmsTable=true DceEndpoint=<dceEndpoint> \
               AlarmsDcrImmutableId=<alarmsDcrImmutableId> AlarmsDcrResourceId=<alarmsDcrId>
```

`tools/check_template_drift.py` compares these standalone templates against `azuredeploy.json`
on every push and PR so they cannot silently fall behind.

## Hunting Queries

Five queries are deployed with the integration and appear under **Microsoft Sentinel >
Hunting**. Nothing to import.

| Query | Reads | Needs |
|---|---|---|
| SOCRadar Alarm Overview | `SOCRadar_Alarms_CL` | `EnableAlarmsTable=true` |
| SOCRadar Critical Alarms | `SOCRadar_Alarms_CL` | `EnableAlarmsTable=true` |
| SOCRadar Alarm Trends | `SOCRadar_Alarms_CL` | `EnableAlarmsTable=true` |
| SOCRadar Incident Correlation | `SecurityIncident` | nothing -- always deployed |
| SOCRadar Audit Analysis | `SOCRadarAuditLog_CL` | `EnableAuditLogging=true` |

The custom tables keep a fixed column list, so a query naming a column outside it would return
nothing forever without failing. `tests/test_hunting_queries.py` checks every column each query
reads against the tables the deployment actually creates.

`socradar-kql-queries.kql` holds these and other queries as plain KQL, for pasting into Logs.

## Analytic Rules

Three scheduled rules ship in `Analytic Rules/` as YAML. They are not created by the
deployment -- import them once the custom tables have data: **Microsoft Sentinel > Analytics >
Import**, then select the files. The first two need `EnableAlarmsTable=true`.

| Rule | Fires when |
|---|---|
| `SOCRadarCriticalAlarmDetection.yaml` | An open alarm arrives with HIGH or CRITICAL severity |
| `SOCRadarAlarmVolumeSpike.yaml` | Hourly alarm count for a type exceeds 3x that type's 7-day hourly average and is above 5 |
| `SOCRadarUnsyncedClosedIncident.yaml` | A closed SOCRadar incident still has no Synced label after 30 minutes |

## Cross-Region / Cross-RG

- Different region -> set `WorkspaceLocation` to the workspace's own region. A workspace's
  region is independent of its resource group's region, so read it from the workspace
  Overview blade instead of assuming they match -- the parameter defaults to the resource
  group's region, which is wrong whenever they differ. Deploying with the wrong value fails with:

  ```
  LinkedResourceNotFound: Linked Workspace '/subscriptions/.../workspaces/<name>'
  was not found in location '<region>'
  ```

  If the workspace name is correct, the region is the cause: set `WorkspaceLocation` to the
  workspace's region and redeploy -- the message names the resource, not the actual cause.
  (The template cannot read the region off the workspace for you: ARM rejects the
  `reference()` function in a resource's `location` field.)
- Different resource group -> set `WorkspaceResourceGroup`. This deploys **incident import and
  sync only**. Both Logic Apps, the Microsoft Sentinel connection and the checkpoint storage
  account go into the deployment RG, and the role assignments the identities need go into the
  workspace RG. Everything analytics-related is skipped, in both resource groups: the custom
  tables, the Data Collection Endpoint and Rules, the workbook and all five hunting queries.
  `EnableAuditLogging` and `EnableAlarmsTable` are forced off inside the import Logic App to
  match, so nothing tries to ingest into a table that was never created -- you get no silent 403s, and no
  analytics. The Microsoft Sentinel onboarding state is also skipped, so the workspace must
  already be onboarded. `IncidentMode=AlertBacked` is not available cross-RG for the same
  reason: the alarms table it needs is never created there and the deployment fails at the
  analytics rule.
- `DeployNewWorkspace` only works in the deployment resource group -- a workspace cannot be
  created in another RG from this template.

## Post-Deployment

The minute-based schedules start 3 minutes after deployment, so role assignments have time to propagate.

## Removing the integration

Deleting the resource group removes everything, including the checkpoint storage account. If you
delete resources individually, remember the storage account -- it is the one resource whose name
is derived rather than fixed:

```bash
az storage account list -g <resource-group> --query "[?starts_with(name,'srinc')].name" -o tsv
```

If the workspace is in **another** resource group, deleting the integration resource group leaves
the two role assignments behind at workspace scope with no principal to grant. Azure keeps them,
and a later install from a different resource group then fails with
`RoleAssignmentUpdateNotPermitted` -- the assignment name is derived from the workspace, the
playbook name and the role, so the new identity collides with the orphan. That deployment failure
is not a clean rollback either: the Logic Apps, storage account and API connections it created
before the role step are left enabled. Remove the orphans first, or reuse the original resource
group name:

```bash
az role assignment list --scope <workspace-resource-id> \
  --query "[?principalName==null].{name:name,role:roleDefinitionName}" -o table
az role assignment delete --ids <id>
```

## Standalone vs. Microsoft Sentinel Content Hub

This repository is the standalone one-click deployment. It provisions the infrastructure (Data Collection Endpoint, Data Collection Rules, and custom tables) as separate resources alongside the Logic Apps.

The same integration is also available as a Microsoft Sentinel Solution via **Content Hub -> SOCRadar**. In that distribution, the infrastructure is provisioned inside the Alarm Import playbook template so it shows up under **Automation -> Playbook templates**. Both paths end up with the same workspace state; choose whichever fits your installation workflow.

## API contract tests

The [Postman collection](postman/README.md) checks, read-only, how the SOCRadar incidents API behaves for status and severity filters. The severity requests test the API contract.

## Support

- **Detailed Documentation (SOCRadar customers):** [Microsoft Azure Sentinel Integration (Bi-Directional)](https://help.socradar.io/hc/en-us/articles/41316851769745-Microsoft-Azure-Sentinel-Integration-Bi-Directional)
- **Support email:** integration@socradar.io
