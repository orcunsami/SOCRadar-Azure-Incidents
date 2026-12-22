#!/usr/bin/env bash
# Usage: run-newman.sh /path/to/.env [--mutate|--empty-window]   (needs SOCRADAR_API_KEY and SOCRADAR_COMPANY_ID)
# Exit: 0 pass | 1 a test failed | 2 setup error | 3 INCONCLUSIVE, not a pass (skipped/blocked/no response)
# --mutate inverts every expectation: all non-skipped tests must turn red (proves they can fail).
# --empty-window moves the 30-day window into the future: must NOT pass (rc 3).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ENVFILE="${1:-.env}"; MUT=0; SHIFT=0
[ "${2:-}" = "--mutate" ] && MUT=1
[ "${2:-}" = "--empty-window" ] && SHIFT=400
TMP="$(mktemp -d)"; umask 077
ENVJSON="$TMP/env.json"; REPORT="$TMP/report.json"
trap 'rm -f "$ENVJSON" "$REPORT"; rmdir "$TMP" 2>/dev/null' EXIT
set -a; source "$ENVFILE" 2>/dev/null; set +a
[ -n "${SOCRADAR_API_KEY:-}" ] && [ -n "${SOCRADAR_COMPANY_ID:-}" ] || { echo "SOCRADAR_API_KEY / SOCRADAR_COMPANY_ID missing"; exit 2; }
WINDOW_DAYS="${SOCRADAR_WINDOW_DAYS:-30}"
[[ "$WINDOW_DAYS" =~ ^([1-9]|[12][0-9]|30)$ ]] || { echo "SOCRADAR_WINDOW_DAYS must be 1-30"; exit 2; }
MUTATE=$MUT SHIFT=$SHIFT WINDOW_DAYS=$WINDOW_DAYS python3 -I - "$ENVJSON" <<'PY'
import json,os,sys
json.dump({"name":"run","values":[
 {"key":"baseUrl","value":"https://platform.socradar.com","enabled":True},
 {"key":"companyId","value":os.environ["SOCRADAR_COMPANY_ID"],"enabled":True},
 {"key":"apiKey","value":os.environ["SOCRADAR_API_KEY"],"type":"secret","enabled":True},
 {"key":"mutate","value":os.environ["MUTATE"],"enabled":True},
 {"key":"windowShiftDays","value":os.environ["SHIFT"],"enabled":True},
 {"key":"windowDays","value":os.environ["WINDOW_DAYS"],"enabled":True}]},open(sys.argv[1],"w"))
PY
(cd "$TMP" && NEWMAN_SUMMARY="$HERE/newman-summary.cjs" NEWMAN_COLLECTION="$HERE/SOCRadar-incidents-v4-contract.postman_collection.json" NEWMAN_ENV="$ENVJSON" NEWMAN_REPORT="$REPORT" npx --yes --package=newman@6 -c 'node "$NEWMAN_SUMMARY" "$(command -v newman)" "$NEWMAN_COLLECTION" "$NEWMAN_ENV" "$NEWMAN_REPORT"') 2>&1 | grep -v "npm warn"
[ -s "$REPORT" ] || { echo "INCONCLUSIVE, not a pass: newman produced no report"; exit 3; }
MUTATE=$MUT python3 -I - "$REPORT" <<'PY'
import json,sys,os,collections
r=json.load(open(sys.argv[1])); s=r["run"]["stats"]; ex=r["run"]["executions"]
mut=os.environ.get('MUTATE')=='1'
print(f"requests={s['requests']['total']} assertions={s['assertions']['total']} failed={s['assertions']['failed']}")
fails=[];incon=[];sk=0;tot=0
print("HTTP codes:",dict(collections.Counter(e.get("statusCode", "no-response") for e in ex)))
for failure in r["run"].get("runtimeFailures", []):
    incon.append("RUNTIME ERROR: "+failure["item"]+" | "+failure["at"])
for e in ex:
    n=e["item"]["name"]
    if not e.get("response"): incon.append("NO-RESPONSE: "+n)
    for a in e.get("assertions",[]):
        tot+=1
        if a.get("skipped"):
            sk+=1; print("SKIP:",n,"|",a["assertion"])
            if "INCONCLUSIVE" in a["assertion"] or "rate limited" in a["assertion"]: incon.append("BLOCKED: "+n)
        elif bool(a.get("error"))!=mut: fails.append((n,a["assertion"]))
print(f"passed={tot-sk-s['assertions']['failed']} failed={s['assertions']['failed']} skipped={sk}")
if mut:
    if incon or tot - sk < 3:
        for m in incon: print(m)
        for n,a in fails: print("MUTATION-STILL-GREEN:",n,"|",a)
        print("INCONCLUSIVE: mutation requires at least three executed expectations and no blocked requests"); sys.exit(3)
    for n,a in fails: print("MUTATION-STILL-GREEN:",n,"|",a)
    print("" if fails else "mutation: every non-skipped test red"); sys.exit(1 if fails else 0)
summ=[f for f in fails if f[0].startswith("z")]; real=[f for f in fails if not f[0].startswith("z")]
for n,a in real: print("FAIL:",n,"|",a)
if real: sys.exit(1)
if summ or incon or tot and sk*2>tot:
    for m in incon: print(m)
    for n,a in summ: print("SUMMARY:",a)
    print(f"INCONCLUSIVE, not a pass ({sk} of {tot} tests skipped)"); sys.exit(3)
print("PASS"); sys.exit(0)
PY
