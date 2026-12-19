#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

ALERTS_INDEX=".internal.alerts-security.alerts-default*"
RUN_ATTACKS=1

if [[ "${1:-}" == "--no-attacks" ]]; then
  RUN_ATTACKS=0
fi

wait_for_url "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" 60
wait_for_url "${KIBANA_URL}/api/status" 120

expected_ids="$(python3 - "$ROOT_DIR" <<'PY'
import glob, json, os, sys
root = sys.argv[1]
for path in sorted(glob.glob(os.path.join(root, "detections/rules/*.json"))):
    with open(path) as fh:
        print(json.load(fh)["rule_id"])
PY
)"
expected_count="$(wc -w <<<"$expected_ids" | tr -d ' ')"

START_TS="$(python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))')"

if (( RUN_ATTACKS )); then
  echo "Sending attack traffic..."
  "${ROOT_DIR}/scripts/attacks/run-all.sh" >/dev/null
else
  echo "Skipping attack traffic (--no-attacks)"
fi

query='{"size":0,"query":{"range":{"kibana.alert.rule.execution.timestamp":{"gte":"'"$START_TS"'"}}},"aggs":{"by_rule":{"terms":{"field":"kibana.alert.rule.rule_id","size":50}}}}'

echo "Waiting for detection rules to generate alerts (up to 180s)..."
deadline=$((SECONDS + 180))
alert_json=""
missing="$expected_ids"
while (( SECONDS < deadline )); do
  alert_json="$(es_api -H 'Content-Type: application/json' "${ES_URL}/${ALERTS_INDEX}/_search" -d "$query")"
  missing="$(printf '%s' "$alert_json" | EXPECTED="$expected_ids" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
got = {b["key"]: b["doc_count"] for b in d.get("aggregations", {}).get("by_rule", {}).get("buckets", [])}
print(" ".join(r for r in os.environ["EXPECTED"].split() if got.get(r, 0) == 0))
')"
  if [[ -z "$missing" ]]; then
    break
  fi
  sleep 5
done

if [[ -n "$missing" ]]; then
  echo "Timed out waiting for alerts from rules: ${missing}" >&2
  echo "Check Kibana Security → Rules for execution errors and Filebeat logs." >&2
  exit 1
fi

printf '%-32s %-10s %-8s %s\n' "RULE_ID" "TYPE" "SEVERITY" "ALERTS"
ALERT_JSON="$alert_json" python3 - "$ROOT_DIR" <<'PY'
import glob, json, os, sys
root = sys.argv[1]
meta = {}
for path in sorted(glob.glob(os.path.join(root, "detections/rules/*.json"))):
    with open(path) as fh:
        rule = json.load(fh)
        meta[rule["rule_id"]] = rule
d = json.loads(os.environ["ALERT_JSON"])
counts = {b["key"]: b["doc_count"] for b in d["aggregations"]["by_rule"]["buckets"]}
for rule_id in sorted(meta):
    print(f"{rule_id:<32} {meta[rule_id]['type']:<10} {meta[rule_id]['severity']:<8} {counts.get(rule_id, 0)}")
PY

echo "All ${expected_count} rules produced alerts."
