# incidents v4 contract tests

Read-only Postman collection that proves how `GET /api/company/{id}/incidents/v4` behaves
(filters, pagination, fields, errors). A red test means the API changed.

**Postman:** Import `SOCRadar-incidents-v4-contract.postman_collection.json` and the environment example.
Fill `companyId` and `apiKey`, select the environment, open the collection, click Run.
Set Delay to 1100 ms, run once, never in parallel (the key is shared, 429 above 1 request/second).

**Newman:** `./run-newman.sh /path/to/.env` (needs `ULTIMATE_KEY`, `ULTIMATE_COMPANY_ID`).
It writes a temporary 0600 environment file, removes it afterwards and prints names only.
`./run-newman.sh /path/to/.env --mutate` inverts every expectation; every test must turn red.

Counts are never hard-coded: the tests check relations (total = sum of parts) over a 30-day window pinned at start.
A test with no data says `SKIPPED, no data`.
