# incidents v4 contract tests

Read-only Postman collection proving how `GET /api/company/{id}/incidents/v4` behaves (filters, pagination, fields, errors). Red = the API changed.

The deployment sends no status filter when **All** is selected and imports all severities. The severity requests here cover the API contract. The integration stores the fields returned by the API and shows Content within the incident description limit. SOCRadar permissions determine which fields the API returns. Limit access to the workspace accordingly.

**Postman:** import the collection and the environment example, fill `companyId` and `apiKey`, set Delay 1100 ms, click Run. Run once, never in parallel (shared key, 429 above 1 request/second).

**Newman:** `./run-newman.sh /path/to/.env` (needs `SOCRADAR_API_KEY`, `SOCRADAR_COMPANY_ID`). Exit 0 pass, 1 fail, 3 `INCONCLUSIVE, not a pass`.
`--mutate` inverts every expectation (all must turn red); `--empty-window` must exit 3.

Counts are never hard-coded: relations only, over a 30-day window pinned at start. Set `SOCRADAR_WINDOW_DAYS=7` (1-30) for high-volume companies. No data = `SKIPPED, no data`; INFO is not proven on a company with no INFO alarm.
The last request (z1) fails when too much was skipped, blocked or rate limited.
