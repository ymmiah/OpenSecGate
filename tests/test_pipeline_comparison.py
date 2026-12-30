"""Verify the retained actual synthetic provider evidence without contacting any controller."""

import json
import runpy
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs" / "evidence"
GITHUB = EVIDENCE / "stage-5-github-actions-normalized-69a7409.zip"
JENKINS = EVIDENCE / "stage-5-jenkins-final-normalized.zip"
RECORD = EVIDENCE / "stage-5-jenkins-verification.json"
COMPARE = runpy.run_path(str(ROOT / "scripts" / "compare_pipeline_evidence.py"))["compare"]


def test_retained_real_provider_artifacts_are_identical():
    result = COMPARE(GITHUB, JENKINS, RECORD)
    assert result["verified_scenarios"] == 5
    assert result["identical_report_file_count"] == result["compared_report_file_count"] == 30
    assert result["identical_completion_markers"] == 5
    assert result == json.loads((EVIDENCE / "stage-5-pipeline-comparison.json").read_text())


def test_tampered_report_archive_rejected(tmp_path):
    target = tmp_path / "modified.zip"
    with zipfile.ZipFile(GITHUB) as original, zipfile.ZipFile(target, "w") as changed:
        for name in original.namelist():
            data = original.read(name)
            if name == "clean/decision.json":
                data += b" "
            changed.writestr(name, data)
    with pytest.raises(ValueError, match="contradictory"):
        COMPARE(target, JENKINS, RECORD)


def test_contradictory_controller_build_result_rejected(tmp_path):
    changed = tmp_path / "jenkins.json"
    record = json.loads(RECORD.read_text())
    clean = next(row for row in record["controller_api_final"]["builds"] if row["number"] == 1)
    clean["result"] = "FAILURE"
    changed.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="contradictory"):
        COMPARE(GITHUB, JENKINS, changed)
