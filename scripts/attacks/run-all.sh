#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

./sqli.sh
./xss.sh
./lfi.sh
./cmdi.sh
./brute-force.sh

echo "[+] Attack traffic sent. Wait for Filebeat to ingest the Nginx logs."
