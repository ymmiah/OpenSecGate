#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root after installing the development dependencies.
cd "$(dirname "$0")/.."
mkdir -p reports
python --version
git rev-parse HEAD > reports/commit.txt
python -m pip freeze > reports/environment.txt

python -m ruff check .
python -m pytest -q --junitxml=reports/junit.xml
python scripts/check_context_enrichment.py

python scripts/check_decision_engine.py
