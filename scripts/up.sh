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

wait_for_url "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" 180
wait_for_url "${KIBANA_URL}/api/status" 240
wait_for_url "${DVWA_URL}/login.php" 180

"${ROOT_DIR}/scripts/setup-dvwa.sh"

echo
echo "Elasticsearch: ${ES_URL} (user: ${ELASTIC_USER})"
echo "Kibana:        ${KIBANA_URL} (user: ${ELASTIC_USER})"
echo "DVWA (Nginx):  ${DVWA_URL}"
