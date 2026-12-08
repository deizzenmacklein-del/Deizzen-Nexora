#!/usr/bin/env bash
set -Eeuo pipefail

# DEIZZEN NEXORA bootstrap entry point.
# This wrapper deliberately does not bypass the Python installer's OS/root checks.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="$(command -v python3 || true)"
if [[ -z "$PYTHON" ]]; then
  echo "ERROR: Python 3 is required. Install it first." >&2
  exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh" >&2
  exit 1
fi
exec "$PYTHON" "$SCRIPT_DIR/nexora.py" --install
