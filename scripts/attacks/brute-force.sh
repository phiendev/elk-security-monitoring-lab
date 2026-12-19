#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

ATTEMPTS="${ATTEMPTS:-8}"

echo "[+] Brute force login (${ATTEMPTS} failed attempts)"
for i in $(seq 1 "$ATTEMPTS"); do
  page="$(curl -fsS --max-time 15 -c "$COOKIE_JAR" "${ATTACK_BASE_URL}/login.php")"
  token="$(extract_user_token <<<"$page")"
  [[ -n "$token" ]] || die "could not extract DVWA CSRF token"

  body="$(curl -fsS --max-time 15 -L -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    --data-urlencode "username=admin" \
    --data-urlencode "password=wrong-password-${i}" \
    --data-urlencode "Login=Login" \
    --data-urlencode "user_token=${token}" \
    "${ATTACK_BASE_URL}/login.php")"
  grep -q "Login failed" <<<"$body" || die "attempt ${i} did not fail as expected"
done

echo "  sent ${ATTEMPTS} failed logins for user 'admin'"
