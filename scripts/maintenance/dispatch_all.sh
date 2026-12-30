#!/usr/bin/env bash
set -euo pipefail

# Delegate authentication, canonicalisation and response accounting to one sender.
if [ "$#" -eq 0 ]; then
  echo "Usage: $0 batch_0.json [batch_1.json ...]" >&2
  exit 2
fi
exec python3 "$(dirname "$0")/tenant_scan.py" "$@"
