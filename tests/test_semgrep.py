"""Tests using Semgrep 1.189.0 reports and deliberately malformed variants."""

import json
from pathlib import Path

import pytest

from opensecgate.adapters import semgrep
from opensecgate.models import Diagnostic, ScanOutcome, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "semgrep"


@pytest.fixture
def report():
    return json.loads((FIXTURES / "positive.sarif").read_text(encoding="utf-8"))


def read(tmp_path, data, exit_code=0):
    path = tmp_path / "report.sarif"
    path.write_text(json.dumps(data), encoding="utf-8")
    return semgrep.read_semgrep_sarif(path, exit_code=exit_code)


def result(report):
    return report["runs"][0]["results"][0]


def rule(report):
    return report["runs"][0]["tool"]["driver"]["rules"][0]


def test_real_positive_report():
    outcome = semgrep.read_semgrep_sarif(FIXTURES / "positive.sarif", exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert (finding.scanner, finding.category) == ("semgrep", "code")
    assert finding.rule_id == "opensecgate-synthetic-print"
    assert finding.severity == Severity.MEDIUM
    assert (finding.file_path, finding.line_number, finding.column_number) == ("example.py", 1, 1)
    assert dict(finding.metadata) == {"end_line": 1, "end_column": 26}
    assert ScanOutcome.from_dict(outcome.to_dict()) == outcome


def test_real_clean_report():
    outcome = semgrep.read_semgrep_sarif(FIXTURES / "clean.sarif", exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert not outcome.findings
    assert outcome.diagnostic is None


@pytest.mark.parametrize(("level", "expected"), [
    ("error", Severity.HIGH), ("warning", Severity.MEDIUM),
    ("note", Severity.LOW), ("none", Severity.UNKNOWN), ("unmapped", Severity.UNKNOWN),
])
def test_result_level_overrides_rule(report, tmp_path, level, expected):
    result(report)["level"] = level
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].severity == expected


def test_missing_severity_is_unknown(report, tmp_path):
    rule(report).pop("defaultConfiguration")
    assert read(tmp_path, report).findings[0].severity == Severity.UNKNOWN


def test_rule_index(report, tmp_path):
    item = result(report)
    item.pop("ruleId")
    item["ruleIndex"] = 0
    assert read(tmp_path, report).findings[0].rule_id == rule(report)["id"]


@pytest.mark.parametrize("index", [True, -2, 1, "0", None])
def test_invalid_rule_index(report, tmp_path, index):
    result(report)["ruleIndex"] = index
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_conflicting_rule_id(report, tmp_path):
    result(report).update(ruleIndex=0, ruleId="different.rule")
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_stable_id_and_no_raw_text(report, tmp_path):
    first = read(tmp_path, report).findings[0]
    item = result(report)
    item["message"]["text"] = "DO_NOT_RETAIN_SYNTHETIC_MARKER"
    item["fingerprints"] = {"matchBasedId/v1": "DO_NOT_RETAIN_SYNTHETIC_MARKER"}
    item["locations"][0]["physicalLocation"]["region"]["snippet"] = {
        "text": "DO_NOT_RETAIN_SYNTHETIC_MARKER"
    }
    second = read(tmp_path, report).findings[0]
    assert first == second
    assert "DO_NOT_RETAIN" not in json.dumps(second.to_dict())


@pytest.mark.parametrize("uri", [
    "/tmp/example.py", "../example.py", "src/%2e%2e/file.py", "file:///tmp/example.py",
    "https://example.com/file.py", "C:/file.py", "src%5cfile.py", "src/%252e%252e/file.py",
    "src/bad%ZZ.py", "src/a.py?secret=x", "src//a.py",
])
def test_unsafe_paths(report, tmp_path, uri):
    result(report)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = uri
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_relative_encoded_path(report, tmp_path):
    result(report)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/a%20b.py"
    assert read(tmp_path, report).findings[0].file_path == "src/a b.py"


def test_no_location(report, tmp_path):
    result(report).pop("locations")
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].file_path is None


@pytest.mark.parametrize("start", [True, 0, -1, "1", None])
def test_bad_location(report, tmp_path, start):
    result(report)["locations"][0]["physicalLocation"]["region"]["startLine"] = start
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_partial_retains_valid_findings(report, tmp_path):
    report["runs"][0]["results"].append({"ruleId": "broken"})
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 1
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT


@pytest.mark.parametrize("exit_code", [1, 2, -9, True])
def test_nonzero_exit_never_success(report, tmp_path, exit_code):
    outcome = read(tmp_path, report, exit_code)
    assert outcome.status != ScanStatus.SUCCESS
    assert outcome.diagnostic == Diagnostic.EXECUTION_FAILED


def test_failed_process_with_empty_report(tmp_path):
    data = json.loads((FIXTURES / "clean.sarif").read_text())
    assert read(tmp_path, data, 2).status == ScanStatus.FAILED


def test_failed_invocation(report, tmp_path):
    report["runs"][0]["invocations"][0]["executionSuccessful"] = False
    assert read(tmp_path, report).status == ScanStatus.PARTIAL


def test_notification(report, tmp_path):
    report["runs"][0]["invocations"][0]["toolExecutionNotifications"] = [{"level": "error"}]
    assert read(tmp_path, report).status == ScanStatus.PARTIAL


@pytest.mark.parametrize("data", [None, [], {}, {"version": "2.1.0", "runs": []},
                                 {"version": "2.1.0", "runs": [{}]}])
def test_bad_envelope(tmp_path, data):
    assert read(tmp_path, data).status == ScanStatus.FAILED


def test_wrong_version(report, tmp_path):
    report["version"] = "2.0"
    assert read(tmp_path, report).diagnostic == Diagnostic.UNSUPPORTED_FORMAT


def test_missing_results(report, tmp_path):
    report["runs"][0].pop("results")
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_wrong_tool(report, tmp_path):
    report["runs"][0]["tool"]["driver"]["name"] = "Other"
    assert read(tmp_path, report).status == ScanStatus.FAILED


@pytest.mark.parametrize("raw", [b"{", b"\xff", b'{"version":"2.1.0","version":"2.1.0"}', b"NaN"])
def test_invalid_json(tmp_path, raw):
    path = tmp_path / "bad.sarif"
    path.write_bytes(raw)
    assert semgrep.read_semgrep_sarif(path, exit_code=0).diagnostic == Diagnostic.REPORT_INVALID


def test_missing_file(tmp_path):
    assert semgrep.read_semgrep_sarif(tmp_path / "missing", exit_code=0).diagnostic == (
        Diagnostic.REPORT_UNREADABLE
    )


def test_report_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep, "MAX_REPORT_BYTES", 1)
    assert read(tmp_path, {}).diagnostic == Diagnostic.REPORT_INVALID
