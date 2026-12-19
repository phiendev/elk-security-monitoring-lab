#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

RULES_DIR="${ROOT_DIR}/detections/rules"

wait_for_url "${KIBANA_URL}/api/status" 180

created=0
updated=0

for rule_file in "${RULES_DIR}"/*.json; do
  [[ -e "$rule_file" ]] || continue

  rule_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rule_id"])' "$rule_file")"
  status="$(curl -sS -o /dev/null -w '%{http_code}' \
    -u "${ELASTIC_USER}:${ELASTIC_PASSWORD}" \
    "${KIBANA_URL}/api/detection_engine/rules?rule_id=${rule_id}")"

  if [[ "$status" == "200" ]]; then
    kibana_api -X PUT "${KIBANA_URL}/api/detection_engine/rules" \
      --data-binary "@${rule_file}" >/dev/null
    updated=$((updated + 1))
  else
    kibana_api -X POST "${KIBANA_URL}/api/detection_engine/rules" \
      --data-binary "@${rule_file}" >/dev/null
    created=$((created + 1))
  fi
done

echo "Detection rules loaded: ${created} created, ${updated} updated"
