#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

if [[ "${1:-}" == "--volumes" ]]; then
  echo "Stopping stack and deleting volumes (logs, Elasticsearch data)..."
  "${COMPOSE[@]}" down --volumes --remove-orphans
else
  echo "Stopping stack (volumes kept)..."
  "${COMPOSE[@]}" down --remove-orphans
fi
