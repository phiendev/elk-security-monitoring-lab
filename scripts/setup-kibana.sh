#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

DATA_VIEW_NAME="nginx-access"
DATA_VIEW_TITLE="logs-nginx.access-*"

existing_id="$(kibana_api "${KIBANA_URL}/api/data_views" \
  | python3 -c 'import json,sys; name=sys.argv[1]; views=json.load(sys.stdin).get("data_view", []); print(next((v["id"] for v in views if v.get("name") == name), ""))' \
  "$DATA_VIEW_NAME")"

if [[ -n "$existing_id" ]]; then
  echo "Kibana data view already exists: ${DATA_VIEW_NAME} (${existing_id})"
  exit 0
fi

payload="$(python3 -c 'import json,sys; print(json.dumps({"data_view": {"title": sys.argv[2], "name": sys.argv[1], "timeFieldName": "@timestamp"}}))' \
  "$DATA_VIEW_NAME" "$DATA_VIEW_TITLE")"

kibana_api -X POST "${KIBANA_URL}/api/data_views/data_view" -d "$payload" >/dev/null
echo "Kibana data view created: ${DATA_VIEW_NAME} -> ${DATA_VIEW_TITLE}"
