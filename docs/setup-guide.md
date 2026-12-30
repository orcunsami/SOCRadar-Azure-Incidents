# Setup guide with screenshots

Red numbers in the screenshots are the click order, 1 to 34 across the whole guide.
Identifiers in the screenshots are blurred.

## 0. What you need

Enter the 3 required values in the Azure deployment form. Review the optional settings in section 2.1.
Order: get your SOCRadar API key and Company ID (1), deploy (2), check the deployment (3), check the Logic Apps (4), check Microsoft Sentinel (5), find the incidents in Microsoft Defender (6).

| Value | Goes to | Where you find it | Section |
|-------|---------|-------------------|---------|
| **Workspace name** | Azure deployment form | Your Microsoft Sentinel workspace, or a new name | 2.1 |
| **SOCRadar API key** | Azure deployment form | SOCRadar platform > API Management, a **Company** key | 1.0, 1.1 |
| **Company ID** | Azure deployment form | SOCRadar platform, the number after `/company/` in the API reference examples | 1.2 |

On the resource group, you need either Owner or both Contributor and User Access Administrator. The deployment creates resources and role assignments.
The deployment takes about 1-2 minutes. In a new workspace with default minute polling, when open alarms are available, the first rows appear about 10 minutes after you select Create. The first incidents appear about 30 to 40 minutes after Create.

## 1.0 SOCRadar platform: API Management

1. Open **API & Integrations** in the left menu, then **API Management**.
2. Under **API Keys**, click **Manage and View All**.

![API Management](images/1-0-api-management.jpg)

## 1.1 Copy a Company API key

3. Use a key of type **Company** (listed under the key name). Hover over the key value and click the copy icon. Goes to **SOCRadar API key** in the Azure form (11).
   The key is needed in the deployment form. Actions sending it have hidden inputs in run history. Alarm data remains visible; restrict access to authorized users.

![API keys](images/1-1-api-keys.jpg)

## 1.2 Find the Company ID

4. Click **API References** in the same menu.
5. Open any request, for example **Incident API V4 > Retrieve incident details**. In the example URL `.../api/company/<number>/incidents/v4` the number is your Company ID. Goes to **Company ID** in the Azure form (12).

![Company ID](images/1-2-company-id.jpg)

## 2.0 Deploy to Azure

6. **Deploy to Azure** in the [README](../README.md). The Custom deployment form opens.

![Deploy button](images/2-0-deploy-button.jpg)

## 2.1 Custom deployment form

Check the subscription. Leave every field you are not told to change. The screenshots use example values.

7. **Resource group**: the one that already holds your Microsoft Sentinel workspace. **Create new** works with **Create workspace** set to **Yes** in step 10.
8. **Region**: the region of that resource group.
9. **Workspace name**: the name of your Microsoft Sentinel workspace.
10. **Create workspace**: **Yes** creates the workspace in **Region** and enables Microsoft Sentinel. **No** uses an existing workspace. Enter **Workspace region (optional)** only if it differs, for example `northeurope`.
11. **SOCRadar API key**: paste the key from 3.
12. **Company ID**: enter the number from 5.

![Custom deployment - Basics](images/2-1-custom-deployment.jpg)

13. From **Basics**, select **Scheduling**, then **Incidents and Sync**.
    - **Scheduling**: **Import schedule** defaults to **Keep the current schedule (recommended)**. Choose **Every few minutes** to use **Polling interval (minutes)**, which defaults to 5 and also applies to Sync. For a daily schedule, choose an hour and set **Import time zone**. **Initial lookback (minutes)** defaults to 600 and accepts 10-10080. Daily Import uses at least 1515 minutes when no checkpoint exists.

    ![Scheduling](images/2-1-scheduling.jpg)

    - **Incidents and Sync**: keep **Incident mode** at **Defender compatible (IncidentMode=AlertBacked)** for the Defender flow in this guide. The workspace must be in the deployment resource group. In **Direct (Microsoft Sentinel only)**, **Workspace resource group (optional)** appears below **Incident mode**. The portal form defaults to **All**. The ARM template parameter defaults select **Open** only. Clear **All** to see the individual choices, with **Open** selected. Select at least one status. Import includes all severities. Defender compatible stores imported closed alarms in the alarms table without opening incidents, while Direct creates already-closed incidents. **Sync severity** defaults to **Yes** and only raises the SOCRadar severity.

    ![Incidents and Sync](images/2-1-incidents-sync.jpg)

14. Select **Additional features** and review the defaults. **Extract entities** adds IP, domain and URL entities to Direct incidents through bookmarks and gives Import the Contributor role. Defender compatible analytics rules map entities automatically. **Review + create** lists the selected alarm statuses. Select **Review + create** and **Create**. Takes 1-2 minutes.

![Review + create](images/2-1-review.jpg)

## 2.2 Deployment complete

15. **Go to resource group**.

![Deployment complete](images/2-2-deployment-complete.jpg)

## 3.0 Resource group > Deployments

16. Left menu **Settings** > **Deployments**.
17. Check that the main deployment and `deploy-alert-backed-rule` show **Succeeded**. The latter installs the analytics rules for alert-backed mode. A deployment using **Keep the current schedule (recommended)** also shows a `read-import-schedule-...` record.

![Deployments](images/3-0-deployments.jpg)

## 3.1 Resource group > Overview

The screenshot is from a deployment with **Create workspace** set to **Yes**: 10 resources, the Log Analytics workspace with Microsoft Sentinel, the checkpoint storage account, a data collection endpoint with two data collection rules, the Microsoft Sentinel API connection, the **SOCRadar Integration Dashboard** workbook and the two Logic Apps. With an existing workspace the list looks the same, plus whatever the resource group already held.

18. Click **Overview** to see the resources.
19. **SOCRadar-Alarm-Import**: opened in 4.0.
20. **SOCRadar-Alarm-Sync**: opened in 4.1.

![Resource group resources](images/3-1-resources.jpg)

## 4.0 SOCRadar-Alarm-Import: run history

With minute polling, the first Import run is scheduled about 3 minutes after deployment. With a daily hour, check its next scheduled slot. Open **SOCRadar-Alarm-Import** (19) and **Run history**.

21. The first run is **Succeeded**. Measured here: it started 3 minutes after the deployment and took 51 seconds for 8 alarms.

If it shows **Failed**, open the run and then **Pagination_Loop**:

- `Unauthorized` on **Get_SOCRadar_Page** means HTTP 401: the key does not belong to this Company ID. HTTP 402 means no credit, an inactive key or an invalid key. Fix it as described in [Rotating the API key](../README.md#rotating-the-api-key).
- An incorrect **Workspace name** with **Create workspace** set to **No** fails deployment before anything is created.

![Import run history](images/4-0-import-runs.jpg)

### Check or change the Import schedule

1. In the deployment resource group, open **SOCRadar-Alarm-Import** in **Logic app designer** and select **Recurrence**.
2. With the default minute polling, expect `frequency=Minute` and `interval=5`. With a newly selected daily hour, expect `frequency=Day`, `interval=1`, the selected `timeZone` and hour, and minute slots from 0 to 55 in steps of five. With `Keep`, compare a supported daily schedule with the previous values.
3. To change the hour or return to minute polling, redeploy to the same resource group and workspace using section 7.0. Open **Recurrence** again to check the resulting schedule.

## 4.1 SOCRadar-Alarm-Sync: run history

Go back to the resource group and open **SOCRadar-Alarm-Sync** (20).

22. **Succeeded**. Sync only has work when you close an incident, so a run with nothing to sync is quick. It does not prove the key works: judge the key by the Import run.

![Sync run history](images/4-1-sync-runs.jpg)

## 5.0 Microsoft Sentinel: Analytics

Open **Microsoft Sentinel**, pick the workspace.

23. **Configuration** > **Analytics**.
24. Five rules named `SOCRadar - ...` are **Enabled**: Lookalike and phishing domain, Vulnerability and CVE, Data leak and PII exposure, Other alarms, Credential exposure. Each one raises an alert, and an incident, for every matching alarm. Incident descriptions show Content fields, then selected alarm fields without duplicates. Lists and objects use readable separators. Deeper object values may retain JSON. Line breaks are preserved. The 5000-byte budget reserves the SOCRadar severity line and alarm link. All returned Content fields are eligible for the description, including nested fields. SOCRadar permissions determine which fields the API returns. Limit access to the workspace accordingly.

![Analytics](images/5-0-analytics.jpg)

## 5.1 Logs: the alarms table

Open the workspace **Logs**. Switch to **KQL mode** if the editor shows *Simple mode*.

25. Enter the query:
    ```
    SOCRadar_Alarms_CL | project TimeGenerated, AlarmId, AlarmMainType, AlarmSubType, Severity, Status
    ```
26. **Run**.
27. One row per imported alarm. In a new workspace, the first rows appear about 10 minutes after Create.

![Logs](images/5-1-logs.jpg)

## 5.2 Incidents

The rule runs every 10 minutes and waits 12 minutes before it reads a new alarm row, so the first incident comes about 20 to 30 minutes after the row reached the table (measured here: 29 minutes).

28. **Threat management** > **Incidents**.
29. One incident per alarm, titled `[SOCRadar] #<alarm id> - <title>`. The incident provider shows Microsoft Defender, because in `AlertBacked` mode the alert is what creates the incident.

![Incidents](images/5-2-incidents.jpg)

## 5.3 Workbooks

30. **Threat management** > **Workbooks**.
31. Click **SOCRadar Integration Dashboard**.
32. **View saved workbook**.

![Workbooks](images/5-3-workbooks.jpg)

The dashboard counts alarms by severity, status and type from the alarms table:

![Workbook](images/5-4-workbook.jpg)

## 6.0 Microsoft Defender portal

Incidents created in this mode are also listed in the Microsoft Defender portal. Open [security.microsoft.com](https://security.microsoft.com) and go to **Cases**. The workspace has to be connected to the Defender portal; if it is not listed, connect it in **System > Settings > Microsoft Sentinel > Workspaces**.

33. **Search**: enter the alarm id from the incident title, or `SOCRadar`. A new case is at the top only when the list is sorted by Case ID, newest first, as in the screenshot; the list can also open sorted by priority.
34. The case has the same title as the Microsoft Sentinel incident.

If the list opens with a **Priority score** filter of 15 to 100, the SOCRadar cases are hidden: SOCRadar incidents score Low (measured 1 to 5; one case showed *Not set*). Click **Reset all** or include **Low priority**, then search again. To keep the view, save the filter with **Filter set > Save**.

![Microsoft Defender cases](images/6-0-defender.jpg)

## 7.0 Before and after updating an existing deployment

1. Open **SOCRadar-Alarm-Import**. Record its current **Recurrence** settings in **Logic app designer** and its enabled state. Under **Development Tools** > **Versions**, note the version you want to compare. Previous versions open in read-only mode. [View previous workflow versions](https://learn.microsoft.com/en-us/azure/logic-apps/manage-logic-apps-with-azure-portal?tabs=consumption#view-previous-versions).
2. Record the query, interval and lookback for any customized SOCRadar analytics rule. See [check an analytics rule's schedule](#71-check-an-analytics-rules-schedule).
3. Before deploying, disable **SOCRadar-Alarm-Import** and wait until the last imported open alarms have incidents, usually 20 to 30 minutes; the deployment enables it again. If you skip this, a waiting alarm can get two incidents.
4. Deploy to the same resource group and workspace. **Incident mode** defaults to **Defender compatible** on redeployment, including for a previous Direct installation. Select **Direct (Microsoft Sentinel only)** to keep that mode. Clear **All** and reselect your previous statuses if you used a narrower filter. After redeployment, On hold alarms can also open incidents in AlertBacked mode. Under **Import schedule**, **Keep the current schedule (recommended)** preserves supported daily schedules and uses **Polling interval (minutes)** otherwise. Choose **Every few minutes** for minute polling or choose a daily hour and set **Import time zone**. For a custom Recurrence, set `minutes` or `startTime` to fix the minute of the hour. Azure chooses the minute when both are omitted and may change it on redeployment.
5. After deploying, compare the recurrence, enabled state and analytics rule settings with your notes. Redeployment re-enables the Logic Apps, and returns analytics rule timing, query and state, and Sync, to the template values.
6. Without a checkpoint, daily Import looks back at least 1515 minutes. AlertBacked Import handles up to 16 new alarms per run with daily scheduling or the default five-minute polling interval. Other minute intervals use a different cap.
7. Existing alarm rows keep their original fields. New imports store the fields returned by the API and leave `ContentRemovedKeys` empty. Old rows retain the data collected by the previous deployment. See [What the alarm table keeps](../README.md#what-the-alarm-table-keeps).

## 7.1 Check an analytics rule's schedule

1. Open [Microsoft Sentinel > Analytics](#50-microsoft-sentinel-analytics) for your workspace. Under **Active rules**, select the SOCRadar rule and choose **Edit**.
2. Open **Set rule logic** and find **Query scheduling**. **Run query every** is the interval. **Lookup data from the last** is the lookback window. [Query scheduling fields](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules#define-the-rule-logic).
3. Compare the values with your notes and leave the editor without saving. The five template rules keep their 10-minute interval and one-day lookback with daily Import.
