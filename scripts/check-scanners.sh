#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python scripts/scanner_tools.py verify
python scripts/scanner_tools.py smoke
