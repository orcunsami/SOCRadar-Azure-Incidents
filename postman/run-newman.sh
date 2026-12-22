#!/usr/bin/env bash
# Usage: run-newman.sh /path/to/.env [--mutate]   (needs ULTIMATE_KEY and ULTIMATE_COMPANY_ID)
# --mutate inverts every expectation: all non-skipped tests must turn red (proves they can fail).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ENVFILE="${1:-.env}"; MUT=0; [ "${2:-}" = "--mutate" ] && MUT=1
TMP="$(mktemp -d)"; umask 077
ENVJSON="$TMP/env.json"; REPORT="$TMP/report.json"
trap 'rm -f "$ENVJSON" "$REPORT"; rmdir "$TMP" 2>/dev/null' EXIT
set -a; source "$ENVFILE" 2>/dev/null; set +a
[ -n "${ULTIMATE_KEY:-}" ] && [ -n "${ULTIMATE_COMPANY_ID:-}" ] || { echo "ULTIMATE_KEY / ULTIMATE_COMPANY_ID missing"; exit 2; }
MUTATE=$MUT python3 -I - "$ENVJSON" <<'PY'
import json,os,sys
json.dump({"name":"run","values":[
 {"key":"baseUrl","value":"https://platform.socradar.com","enabled":True},
 {"key":"companyId","value":os.environ["ULTIMATE_COMPANY_ID"],"enabled":True},
 {"key":"apiKey","value":os.environ["ULTIMATE_KEY"],"type":"secret","enabled":True},
 {"key":"mutate","value":os.environ["MUTATE"],"enabled":True}]},open(sys.argv[1],"w"))
PY
(cd "$TMP" && npx --yes newman@6 run "$HERE/SOCRadar-incidents-v4-contract.postman_collection.json" \
  -e "$ENVJSON" --delay-request 1100 --silent -r json --reporter-json-export "$REPORT")
MUTATE=$MUT python3 -I - "$REPORT" <<'PY'
import json,sys,os
r=json.load(open(sys.argv[1])); s=r["run"]["stats"]; ex=r["run"]["executions"]
print(f"requests={s['requests']['total']} assertions={s['assertions']['total']} failed={s['assertions']['failed']}")
mut=os.environ.get('MUTATE')=='1'
for e in ex:
    for a in e.get("assertions",[]):
        if a.get("skipped"): print("SKIP:",e["item"]["name"],"|",a["assertion"])
        elif bool(a.get("error"))!=mut: print("MUTATION-STILL-GREEN:" if mut else "FAIL:",e["item"]["name"],"|",a["assertion"])
    if not e.get("response"): print("NO-RESPONSE:",e["item"]["name"])
bad=sum(1 for e in ex for a in e.get("assertions",[]) if not a.get("skipped") and bool(a.get("error"))!=mut)
print("mutation: every non-skipped test red" if mut and not bad else "")
sys.exit(1 if bad else 0)
PY
