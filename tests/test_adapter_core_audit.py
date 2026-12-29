"""Regression tests for the offline scanner adapter core audit."""

import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
from test_integration import COUNTS, changed, reports

from opensecgate._bounded_io import read_bounded_bytes
from opensecgate.adapters import gitleaks, osv, semgrep, zizmor
from opensecgate.decision import evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import combine_reports
from opensecgate.models import Diagnostic, ScanStatus
from opensecgate.policy import load_policy

READERS = (
    semgrep.read_semgrep_sarif,
    osv.read_osv_json,
    gitleaks.read_gitleaks_json,
    zizmor.read_zizmor_json,
)
DAY = date(2026, 12, 23)
ROOT = Path(__file__).resolve().parents[1]


def _assert_gate_blocks(source, index):
    batch = reports("clean")
    batch[index] = source
    combined = combine_reports(batch)
    assert combined.status == ScanStatus.PARTIAL
    assert not combined.is_clean
    decision = evaluate_report(
        enrich_report(combined, inputs=ContextInputs(as_of=DAY)),
        load_policy(ROOT / "policy.yml"),
    )
    assert decision.input_valid
    assert decision.decision == "BLOCK"
    assert not decision.is_clean


@pytest.mark.parametrize("reader", READERS)
def test_invalid_report_argument_and_directory_are_unreadable(reader, tmp_path):
    for path in (None, tmp_path):
        outcome = reader(path, exit_code=0)
        assert outcome.status == ScanStatus.FAILED
        assert outcome.diagnostic == Diagnostic.REPORT_UNREADABLE
        assert not outcome.findings


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX named pipes required")
@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("mode", ["direct", "replacement"])
def test_special_file_cannot_hang_report_reader(reader, mode, tmp_path):
    # Isolate the call so any regression is bounded by a subprocess timeout,
    # including a report replaced after the initial regular-file check.
    path = tmp_path / "report"
    code = """
import json
import os
import sys
from pathlib import Path
from importlib import import_module

reader = getattr(import_module(sys.argv[1]), sys.argv[2])
path = Path(sys.argv[3])
if sys.argv[4] == "direct":
    os.mkfifo(path)
else:
    path.write_text("[]", encoding="utf-8")
    original_open = os.open
    def replace_before_open(filename, flags, *args, **kwargs):
        if Path(filename) == path:
            path.unlink()
            os.mkfifo(path)
        return original_open(filename, flags, *args, **kwargs)
    os.open = replace_before_open
outcome = reader(path, exit_code=0)
print(json.dumps(outcome.to_dict()))
"""
    run = subprocess.run(
        [sys.executable, "-B", "-c", code, reader.__module__, reader.__name__, str(path), mode],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    outcome = json.loads(run.stdout)
    assert outcome["status"] == "FAILED"
    assert outcome["diagnostic"] == "REPORT_UNREADABLE"
    assert not outcome["findings"]


@pytest.mark.parametrize("field", ["toolExecutionNotifications", "toolConfigurationNotifications"])
@pytest.mark.parametrize(
    "notification",
    [
        {"message": {"text": "Synthetic diagnostic"}},
        {"level": False},
        {"level": None},
        {"level": "unsupported"},
        {"level": ["note"]},
        None,
    ],
)
def test_missing_or_malformed_semgrep_notification_level_is_incomplete(
    tmp_path, field, notification
):
    data = json.loads(reports("clean")[0].path.read_text(encoding="utf-8"))
    data["runs"][0]["invocations"][0][field] = [notification]
    source = changed(reports("clean")[0], tmp_path, data)
    outcome = semgrep.read_semgrep_sarif(source.path, exit_code=0)
    assert outcome.status == ScanStatus.FAILED
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT
    _assert_gate_blocks(source, 0)


@pytest.mark.parametrize("label", ["clean", "positive"])
@pytest.mark.parametrize("exit_code", [2, -9, False, "0", None])
def test_contradictory_or_malformed_semgrep_invocation_exit_is_incomplete(
    tmp_path, label, exit_code
):
    data = json.loads(reports(label)[0].path.read_text(encoding="utf-8"))
    data["runs"][0]["invocations"][0]["exitCode"] = exit_code
    source = changed(reports(label)[0], tmp_path, data)
    outcome = semgrep.read_semgrep_sarif(source.path, exit_code=0)
    assert outcome.status == (ScanStatus.PARTIAL if label == "positive" else ScanStatus.FAILED)
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT
    assert len(outcome.findings) == (1 if label == "positive" else 0)
    _assert_gate_blocks(source, 0)


@pytest.mark.parametrize("kind", ["malformed-list", "malformed-item", "bad-notifications"])
def test_malformed_invocation_retains_safe_semgrep_finding(tmp_path, kind):
    data = json.loads(reports()[0].path.read_text(encoding="utf-8"))
    run = data["runs"][0]
    if kind == "malformed-list":
        run["invocations"] = {}
    elif kind == "malformed-item":
        run["invocations"] = [None]
    else:
        run["invocations"][0]["toolExecutionNotifications"] = {}
    source = changed(reports()[0], tmp_path, data)
    outcome = semgrep.read_semgrep_sarif(source.path, exit_code=0)
    assert outcome.status == ScanStatus.PARTIAL
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT
    assert len(outcome.findings) == 1


@pytest.mark.parametrize("level", ["none", "note"])
def test_explicit_low_severity_semgrep_notification_remains_supported(tmp_path, level):
    data = json.loads(reports("clean")[0].path.read_text(encoding="utf-8"))
    invocation = data["runs"][0]["invocations"][0]
    invocation["exitCode"] = 0
    invocation["toolExecutionNotifications"] = [{"level": level}]
    source = changed(reports("clean")[0], tmp_path, data)
    outcome = semgrep.read_semgrep_sarif(source.path, exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert not outcome.findings


@pytest.mark.parametrize("label", ["clean", "positive"])
@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("summary", None),
        ("summary", 0),
        ("summary", ""),
        ("summary", []),
        ("allowlist", False),
        ("allowlist", 0),
        ("allowlist", ""),
        ("allowlist", {}),
    ],
)
def test_falsey_malformed_osv_license_metadata_is_incomplete(tmp_path, label, field, bad_value):
    data = json.loads(reports(label)[1].path.read_text(encoding="utf-8"))
    data["experimental_config"]["licenses"][field] = bad_value
    original = reports(label)[1]
    source = changed(original, tmp_path, data)
    outcome = osv.read_osv_json(source.path, exit_code=original.exit_code)
    assert outcome.status == (ScanStatus.PARTIAL if label == "positive" else ScanStatus.FAILED)
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT
    assert len(outcome.findings) == (COUNTS[1] if label == "positive" else 0)
    _assert_gate_blocks(source, 1)


@pytest.mark.parametrize("licenses", [{}, {"summary": False, "allowlist": None}])
def test_valid_disabled_osv_license_metadata_stays_clean(tmp_path, licenses):
    data = json.loads(reports("clean")[1].path.read_text(encoding="utf-8"))
    data["experimental_config"]["licenses"] = licenses
    source = changed(reports("clean")[1], tmp_path, data)
    outcome = osv.read_osv_json(source.path, exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert not outcome.findings


@pytest.mark.parametrize("limit", [-1, -2, False, 1.0])
def test_invalid_shared_read_bound_is_never_unbounded(limit, tmp_path):
    path = tmp_path / "bounded"
    path.write_bytes(b"synthetic input")
    with pytest.raises(ValueError):
        read_bounded_bytes(path, limit)


def test_shared_reader_returns_only_limit_and_sentinel(tmp_path):
    path = tmp_path / "bounded"
    path.write_bytes(b"0123456789")
    assert read_bounded_bytes(path, 4) == b"01234"
    assert read_bounded_bytes(path, 20) == b"0123456789"
