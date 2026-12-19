#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/scripts/lib.sh"

ATTACK_BASE_URL="${DVWA_URL%/}"
COOKIE_JAR="$(mktemp)"
trap 'rm -f "$COOKIE_JAR"' EXIT

# This lab is local-only. Refuse to send attack traffic anywhere else.
if [[ ! "$ATTACK_BASE_URL" =~ ^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$ ]]; then
  echo "refusing to send attacks to non-local target: $ATTACK_BASE_URL" >&2
  exit 1
fi

die() {
  echo "error: $*" >&2
  exit 1
}

extract_user_token() {
  grep -oE "name=['\"]user_token['\"][^>]*value=['\"][^'\"]+" \
    | head -n1 \
    | sed -E "s/.*value=['\"]([^'\"]+).*/\1/"
}

attack_login() {
  local page token body
  page="$(curl -fsS --max-time 15 -c "$COOKIE_JAR" "${ATTACK_BASE_URL}/login.php")"
  token="$(extract_user_token <<<"$page")"
  [[ -n "$token" ]] || die "could not extract DVWA CSRF token"

  body="$(curl -fsS --max-time 15 -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    --data-urlencode "username=admin" \
    --data-urlencode "password=password" \
    --data-urlencode "Login=Login" \
    --data-urlencode "user_token=${token}" \
    "${ATTACK_BASE_URL}/login.php")"
  grep -q "You have logged in" <<<"$body" || die "DVWA login failed"
}

hit() {
  local label="$1" url="$2" status
  status="$(curl -sS --max-time 15 -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    -o /dev/null -w '%{http_code}' "$url")"
  [[ "$status" == "200" ]] || die "$label returned HTTP $status"
  printf '  %-14s HTTP %s  %s\n' "$label" "$status" "$url"
}

hit_post() {
  local label="$1" url="$2" status
  status="$(curl -sS --max-time 15 -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    -X POST --data 'Submit=Submit' -o /dev/null -w '%{http_code}' "$url")"
  [[ "$status" == "200" ]] || die "$label returned HTTP $status"
  printf '  %-14s HTTP %s  %s\n' "$label" "$status" "$url"
}
