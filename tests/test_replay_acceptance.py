"""Ensure development replay evidence, not just individual assertions, stays reproducible."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs" / "evidence"


@pytest.mark.parametrize("seed", ["0", "42"])
def test_complete_context_and_decision_replays_match_reviewed_baseline(tmp_path, seed):
    """A change to the development contract requires explicit evidence review."""
    expected = json.loads(
        (EVIDENCE / "stage-4-acceptance.json").read_text(encoding="utf-8")
    )["replay_sha256"]
    env = {**os.environ, "PYTHONHASHSEED": seed}
    for label, script in (
        ("context", "check_context_enrichment.py"),
        ("decision", "check_decision_engine.py"),
    ):
        output = tmp_path / f"{label}.json"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), "--output", str(output)],
            check=True,
            capture_output=True,
            cwd=ROOT,
            env=env,
            timeout=30,
        )
        # Read text so the digest represents canonical LF JSON on any host.
        raw = output.read_text(encoding="utf-8")
        assert raw == json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n"
        assert hashlib.sha256(raw.encode("utf-8")).hexdigest() == expected[label]
        if label == "decision":
            assert raw == (EVIDENCE / "stage-4-decision-replay.json").read_text(encoding="utf-8")
