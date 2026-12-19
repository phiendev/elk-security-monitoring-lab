#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Create the git-ignored local env file on first run.
if [[ ! -f "$ROOT_DIR/.env" ]]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env"
  echo "created $ROOT_DIR/.env from .env.example (local demo credentials)" >&2
fi

# Load local overrides (ports, versions, demo credentials). Never commit .env.
set -a
# shellcheck disable=SC1091
source "$ROOT_DIR/.env"
set +a

COMPOSE=(docker compose --project-directory "$ROOT_DIR" -f "$ROOT_DIR/docker-compose.yml")
ES_URL="${ES_URL:-http://localhost:${ELASTICSEARCH_PORT:-9200}}"
KIBANA_URL="${KIBANA_URL:-http://localhost:${KIBANA_PORT:-5601}}"
DVWA_URL="${DVWA_URL:-http://localhost:${DVWA_HTTP_PORT:-8081}}"

ELASTIC_USER="${ELASTIC_USER:-elastic}"
CURL_AUTH=()
if [[ -n "${ELASTIC_PASSWORD:-}" ]]; then
  CURL_AUTH=(-u "${ELASTIC_USER}:${ELASTIC_PASSWORD}")
fi

wait_for_url() {
  local url="$1" timeout="${2:-120}" start
  start=$(date +%s)
  until curl -fsS "${CURL_AUTH[@]}" --max-time 5 "$url" >/dev/null 2>&1; do
    if (( $(date +%s) - start >= timeout )); then
      echo "timed out waiting for $url" >&2
      return 1
    fi
    sleep 2
  done
}

es_api() {
  curl -fsS "${CURL_AUTH[@]}" "$@"
}

kibana_api() {
  curl -fsS "${CURL_AUTH[@]}" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@"
}
