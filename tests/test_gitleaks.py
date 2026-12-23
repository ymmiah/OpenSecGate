"""Acceptance tests for redacted Gitleaks directory reports."""

import json
from copy import deepcopy
from pathlib import Path

import pytest

from opensecgate.adapters import gitleaks
from opensecgate.models import Diagnostic, ScanOutcome, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "gitleaks"


@pytest.fixture
def report():
    return json.loads((FIXTURES / "positive.json").read_text(encoding="utf-8"))


def read(tmp_path, data, exit_code=23, root=None):
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(data), encoding="utf-8")
    return gitleaks.read_gitleaks_json(report_path, exit_code=exit_code, repository_root=root)


def test_actual_positive():
    outcome = gitleaks.read_gitleaks_json(FIXTURES / "positive.json", exit_code=23)
    assert outcome.status == ScanStatus.SUCCESS
    finding, = outcome.findings
    assert (finding.scanner, finding.category) == ("gitleaks", "secret")
    assert (finding.rule_id, finding.file_path) == ("opensecgate-synthetic-marker", "example.txt")
    assert (finding.line_number, finding.column_number) == (1, 8)
    assert finding.severity == Severity.UNKNOWN
    assert finding.message == "Potential secret detected."
    assert dict(finding.metadata) == {"end_line": 1, "end_column": 35}
    assert ScanOutcome.from_dict(outcome.to_dict()) == outcome


def test_actual_clean():
    outcome = gitleaks.read_gitleaks_json(FIXTURES / "clean.json", exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings == ()
    assert outcome.diagnostic is None


@pytest.mark.parametrize("field", ["Match", "Secret"])
@pytest.mark.parametrize("raw", ["SYNTHETIC_DO_NOT_RETAIN", "", None, ["REDACTED"], {}])
def test_unredacted_payload_is_rejected(report, tmp_path, field, raw):
    report[0][field] = raw
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.FAILED
    assert not outcome.findings
    assert "SYNTHETIC_DO_NOT_RETAIN" not in json.dumps(outcome.to_dict())


def test_sanitised_fields_can_be_omitted(report, tmp_path):
    report[0].pop("Secret")
    report[0].pop("Match")
    assert read(tmp_path, report).status == ScanStatus.SUCCESS


def test_raw_upstream_metadata_not_retained(report, tmp_path):
    initial = read(tmp_path, report).findings[0]
    for field in ("Description", "Entropy", "Author", "Email", "Message", "Tags", "Fingerprint"):
        report[0][field] = "SYNTHETIC_DO_NOT_RETAIN"
    actual = read(tmp_path, report).findings[0]
    assert initial == actual
    assert "SYNTHETIC_DO_NOT_RETAIN" not in json.dumps(actual.to_dict())


def test_mixed_redacted_and_unredacted(report, tmp_path):
    bad = deepcopy(report[0])
    bad["Secret"] = "SYNTHETIC_DO_NOT_RETAIN"
    report.append(bad)
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 1
    assert "SYNTHETIC_DO_NOT_RETAIN" not in json.dumps(outcome.to_dict())


@pytest.mark.parametrize("rule", [None, "", "bad rule", "../unsafe", True, "a" * 513])
def test_invalid_rule_id(report, tmp_path, rule):
    report[0]["RuleID"] = rule
    assert read(tmp_path, report).status == ScanStatus.FAILED


@pytest.mark.parametrize("path", [
    "../file", "/outside/file", "file:///tmp/file", "C:\\Users\\file",
    "src/../file", "src//file", "src/%2e%2e/file", "src/./file", "/repo",
    None, "", "src/\nfile",
])
def test_unsafe_path_keeps_only_safe_evidence(report, tmp_path, path):
    report[0]["File"] = path
    outcome = read(tmp_path, report, root="/repo")
    assert outcome.status == ScanStatus.PARTIAL
    finding, = outcome.findings
    assert finding.file_path is None
    assert finding.line_number is None
    assert finding.column_number is None
    assert not finding.metadata


def test_absolute_inside_root(report, tmp_path):
    report[0]["File"] = "/repo/example.txt"
    outcome = read(tmp_path, report, root="/repo")
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].file_path == "example.txt"


def test_absolute_without_root(report, tmp_path):
    report[0]["File"] = "/repo/example.txt"
    assert read(tmp_path, report).status == ScanStatus.PARTIAL


def test_relative_prefix(report, tmp_path):
    report[0]["File"] = "./src/example.txt"
    assert read(tmp_path, report).findings[0].file_path == "src/example.txt"


def test_symlink_source(report, tmp_path):
    report[0]["SymlinkFile"] = "/outside/example.txt"
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert outcome.findings[0].file_path is None


def test_git_history_report_unsupported(report, tmp_path):
    report[0]["Commit"] = "abc123"
    assert read(tmp_path, report).status == ScanStatus.FAILED


@pytest.mark.parametrize(("field", "value"), [
    ("StartLine", True), ("StartLine", 0), ("StartColumn", -1),
    ("EndLine", 0), ("EndColumn", "12"), ("EndColumn", 1), ("StartLine", 2),
])
def test_invalid_positions_keep_rule_and_path(report, tmp_path, field, value):
    report[0][field] = value
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    finding, = outcome.findings
    assert finding.file_path == "example.txt"
    assert finding.line_number is None
    assert not finding.metadata


def test_missing_coordinates(report, tmp_path):
    for key in ("StartLine", "StartColumn", "EndLine", "EndColumn"):
        report[0].pop(key)
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].line_number is None


def test_multiline(report, tmp_path):
    report[0]["EndLine"] = 2
    report[0]["EndColumn"] = 1
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].metadata["end_line"] == 2


def test_unique_locations(report, tmp_path):
    other = deepcopy(report[0])
    other.update(StartLine=2, EndLine=2)
    report.append(other)
    outcome = read(tmp_path, report)
    assert len(outcome.findings) == 2
    assert len({item.finding_id for item in outcome.findings}) == 2
    assert all(item.occurrence_index is None for item in outcome.findings)


def test_safe_collision_indices_stable(report, tmp_path):
    other = deepcopy(report[0])
    other["EndColumn"] = 36
    report.append(other)
    first = read(tmp_path, report)
    report.reverse()
    second = read(tmp_path, report)
    assert first == second
    assert len({item.finding_id for item in first.findings}) == 2
    assert {item.occurrence_index for item in first.findings} == {1, 2}


def test_identical_records_preserve_multiplicity(report, tmp_path):
    report.append(deepcopy(report[0]))
    outcome = read(tmp_path, report)
    assert len({item.finding_id for item in outcome.findings}) == 2
    assert len(outcome.findings) == 2


@pytest.mark.parametrize("exit_code", [0, 1, 2, 127, -9, True])
def test_wrong_exit_code_never_succeeds(report, tmp_path, exit_code):
    outcome = read(tmp_path, report, exit_code=exit_code)
    assert outcome.status != ScanStatus.SUCCESS
    assert outcome.diagnostic == Diagnostic.EXECUTION_FAILED


@pytest.mark.parametrize("exit_code", [1, 23, 2, -9])
def test_failed_empty_report(tmp_path, exit_code):
    outcome = read(tmp_path, [], exit_code=exit_code)
    assert outcome.status == ScanStatus.FAILED
    assert outcome.diagnostic == Diagnostic.EXECUTION_FAILED


def test_bad_record_does_not_hide_good_one(report, tmp_path):
    report.append("broken")
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 1


@pytest.mark.parametrize("data", [None, {}, {"results": []}, "invalid"])
def test_invalid_structure(tmp_path, data):
    assert read(tmp_path, data, exit_code=0).diagnostic == Diagnostic.REPORT_INVALID


@pytest.mark.parametrize("raw", [b"{", b"\xff", b'[{"RuleID":"a","RuleID":"b"}]', b"[NaN]"])
def test_invalid_json(tmp_path, raw):
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    assert gitleaks.read_gitleaks_json(path, exit_code=0).diagnostic == Diagnostic.REPORT_INVALID


def test_missing_and_oversized_report(tmp_path, monkeypatch):
    assert gitleaks.read_gitleaks_json(tmp_path / "missing", exit_code=0).diagnostic == (
        Diagnostic.REPORT_UNREADABLE
    )
    monkeypatch.setattr(gitleaks, "MAX_REPORT_BYTES", 1)
    assert read(tmp_path, [], exit_code=0).diagnostic == Diagnostic.REPORT_INVALID
