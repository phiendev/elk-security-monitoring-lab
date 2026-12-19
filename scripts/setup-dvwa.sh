#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

COOKIE_JAR="$(mktemp)"
trap 'rm -f "$COOKIE_JAR"' EXIT

echo "Waiting for DVWA behind Nginx at ${DVWA_URL} ..."
wait_for_url "${DVWA_URL}/login.php" 180

echo "Initializing DVWA database via setup.php ..."
SETUP_PAGE="$(curl -fsS -c "$COOKIE_JAR" "${DVWA_URL}/setup.php")"
TOKEN="$(printf '%s' "$SETUP_PAGE" \
  | grep -oE "name=['\"]user_token['\"][^>]*value=['\"][^'\"]+" \
  | head -n1 \
  | sed -E "s/.*value=['\"]([^'\"]+).*/\1/")"

if [[ -z "$TOKEN" ]]; then
  echo "failed to extract CSRF user_token from setup.php" >&2
  exit 1
fi

RESPONSE="$(curl -fsS -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" -X POST "${DVWA_URL}/setup.php" \
  --data-urlencode "create_db=Create / Reset Database" \
  --data-urlencode "user_token=${TOKEN}")"

if ! grep -q "Setup successful" <<<"$RESPONSE"; then
  echo "DVWA setup did not report success" >&2
  printf '%s' "$RESPONSE" | grep -iE 'error|could not|failed|message' | head -10 >&2 || true
  exit 1
fi

echo "DVWA database initialized."
