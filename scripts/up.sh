#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

echo "Starting Elasticsearch..."
"${COMPOSE[@]}" up -d --wait elasticsearch

echo "Configuring kibana_system and starting Kibana..."
"${COMPOSE[@]}" up -d kibana

echo "Starting MariaDB, DVWA and Nginx..."
"${COMPOSE[@]}" up -d --wait db
"${COMPOSE[@]}" up -d dvwa nginx

echo "Starting Filebeat..."
"${COMPOSE[@]}" up -d filebeat

wait_for_url "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" 180
wait_for_url "${KIBANA_URL}/api/status" 240
wait_for_url "${DVWA_URL}/login.php" 180

"${ROOT_DIR}/scripts/setup-dvwa.sh"
"${ROOT_DIR}/scripts/setup-kibana.sh"

echo "Waiting for Filebeat to ingest Nginx logs..."
count=0
for _ in {1..30}; do
  count="$(es_api "${ES_URL}/logs-nginx.access-*/_count" 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count", 0))' 2>/dev/null || echo 0)"
  (( count > 0 )) && break
  sleep 2
done
if (( count == 0 )); then
  echo "Filebeat has not ingested any Nginx logs (check: docker logs elk-filebeat)" >&2
  exit 1
fi

"${ROOT_DIR}/scripts/setup-detections.sh"

echo
echo "Elasticsearch: ${ES_URL} (user: ${ELASTIC_USER})"
echo "Kibana:        ${KIBANA_URL} (user: ${ELASTIC_USER})"
echo "DVWA (Nginx):  ${DVWA_URL}"
echo "Logs index:    logs-nginx.access-* (${count} docs)"
