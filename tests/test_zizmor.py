"""Tests for offline zizmor JSON-v1 report normalisation."""

import json
from copy import deepcopy
from pathlib import Path

import pytest

from opensecgate.adapters import zizmor
from opensecgate.models import Diagnostic, ScanOutcome, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "zizmor"


@pytest.fixture
def report():
    return json.loads((FIXTURES / "positive.json").read_text())


def read(tmp_path, data, exit_code=14, root=None):
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(data))
    return zizmor.read_zizmor_json(report_path, exit_code=exit_code, repository_root=root)


def primary(record):
    return next(item for item in record["locations"] if item["symbolic"]["kind"] == "Primary")


def test_actual_positive():
    outcome = zizmor.read_zizmor_json(FIXTURES / "positive.json", exit_code=14)
    assert outcome.status == ScanStatus.SUCCESS
    findings = {item.rule_id: item for item in outcome.findings}
    assert set(findings) == {"artipacked", "unpinned-uses"}
    assert findings["artipacked"].severity == Severity.MEDIUM
    item = findings["unpinned-uses"]
    assert item.severity == Severity.HIGH
    assert item.file_path == ".github/workflows/positive.yml"
    assert (item.line_number, item.column_number) == (8, 15)
    assert dict(item.metadata) == {"end_line": 8, "end_column": 34}
    assert item.category == "workflow"
    assert item.scanner == "zizmor"
    assert ScanOutcome.from_dict(outcome.to_dict()) == outcome


def test_actual_clean():
    result = zizmor.read_zizmor_json(FIXTURES / "clean.json", exit_code=0)
    assert result.status == ScanStatus.SUCCESS
    assert result.findings == ()


@pytest.mark.parametrize(("source", "expected", "code"), [
    ("Informational", Severity.INFO, 11), ("Low", Severity.LOW, 12),
    ("Medium", Severity.MEDIUM, 13), ("High", Severity.HIGH, 14),
])
def test_severity_mapping(report, tmp_path, source, expected, code):
    record = report[0]
    record["determinations"]["severity"] = source
    result = read(tmp_path, [record], code)
    assert result.status == ScanStatus.SUCCESS
    assert result.findings[0].severity == expected


@pytest.mark.parametrize("severity", [None, "Critical", "Unknown", "HIGH", {}, [], True])
def test_unknown_severity_is_partial(report, tmp_path, severity):
    report[0]["determinations"]["severity"] = severity
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    assert any(item.severity == Severity.UNKNOWN for item in result.findings)


@pytest.mark.parametrize("value", [None, "", "bad rule", "../rule", False, "a" * 513])
def test_invalid_rule(report, tmp_path, value):
    report[0]["ident"] = value
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    assert len(result.findings) == 1


@pytest.mark.parametrize("value", [True, None, "false", 0, {}])
def test_ignored_or_invalid_ignored_flag(report, tmp_path, value):
    report[0]["ignored"] = value
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    assert len(result.findings) == 1


@pytest.mark.parametrize("path", [
    "/etc/file.yml", "../file.yml", "file:///tmp/x.yml", "C:\\file.yml",
    "a/../file.yml", "a//file.yml", "a/%2e%2e/file.yml", "a/./file.yml",
    None, "", "a/\nfile.yml", "file.txt", "/repo",
])
def test_invalid_location_preserves_rule(report, tmp_path, path):
    primary(report[0])["symbolic"]["key"]["Local"]["verbatim_path"] = path
    result = read(tmp_path, report, root="/repo")
    assert result.status == ScanStatus.PARTIAL
    item = next(f for f in result.findings if f.rule_id == "artipacked")
    assert item.file_path is None
    assert item.line_number is None


def test_absolute_under_root(report, tmp_path):
    primary(report[0])["symbolic"]["key"]["Local"]["verbatim_path"] = "/repo/a.yml"
    result = read(tmp_path, report, root="/repo")
    assert result.status == ScanStatus.SUCCESS
    assert any(item.file_path == "a.yml" for item in result.findings)


def test_absolute_without_root(report, tmp_path):
    primary(report[0])["symbolic"]["key"]["Local"]["verbatim_path"] = "/repo/a.yml"
    assert read(tmp_path, report).status == ScanStatus.PARTIAL


def test_remote_source(report, tmp_path):
    primary(report[0])["symbolic"]["key"] = {"Remote": {"url": "https://example.org/file.yml"}}
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    assert all(item.file_path != "https://example.org/file.yml" for item in result.findings)


@pytest.mark.parametrize(("point", "key", "value"), [
    ("start_point", "row", True), ("start_point", "column", -1),
    ("end_point", "row", "8"), ("end_point", "column", None),
    ("start_point", "row", 99), ("end_point", "column", 0),
])
def test_malformed_coordinates_keep_path(report, tmp_path, point, key, value):
    primary(report[0])["concrete"]["location"][point][key] = value
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    item = next(f for f in result.findings if f.rule_id == "artipacked")
    assert item.file_path == ".github/workflows/positive.yml"
    assert item.line_number is None


def test_zero_based_first_character(report, tmp_path):
    primary(report[0])["concrete"]["location"]["start_point"] = {"row": 0, "column": 0}
    result = read(tmp_path, report)
    assert result.status == ScanStatus.SUCCESS
    item = next(f for f in result.findings if f.rule_id == "artipacked")
    assert (item.line_number, item.column_number) == (1, 1)


@pytest.mark.parametrize("locations", [[], None, {}, [None]])
def test_missing_primary(report, tmp_path, locations):
    report[0]["locations"] = locations
    result = read(tmp_path, report)
    assert result.status == ScanStatus.PARTIAL
    assert len(result.findings) == 2


def test_multiple_primary_locations(report, tmp_path):
    distinct = deepcopy(primary(report[0]))
    distinct["symbolic"]["key"]["Local"]["verbatim_path"] = "other.yml"
    report[0]["locations"].append(distinct)
    result = read(tmp_path, report)
    assert result.status == ScanStatus.SUCCESS
    assert len(result.findings) == 3
    assert len({f.finding_id for f in result.findings}) == 3


def test_duplicate_occurrences_and_order(report, tmp_path):
    report.append(deepcopy(report[0]))
    first = read(tmp_path, report)
    second = read(tmp_path, report[::-1])
    assert first == second
    assert len({f.finding_id for f in first.findings}) == 3
    assert sorted(f.occurrence_index for f in first.findings if f.rule_id == "artipacked") == [1, 2]


def test_upstream_text_is_not_retained(report, tmp_path):
    original = read(tmp_path, report)
    record = report[0]
    record.update(desc="SYNTHETIC_NOT_RETAINED", url="SYNTHETIC_NOT_RETAINED",
                  fixes=[{"title": "SYNTHETIC_NOT_RETAINED"}])
    loc = primary(record)
    loc["symbolic"]["annotation"] = "SYNTHETIC_NOT_RETAINED"
    loc["concrete"]["feature"] = "SYNTHETIC_NOT_RETAINED"
    loc["concrete"]["comments"] = ["SYNTHETIC_NOT_RETAINED"]
    actual = read(tmp_path, report)
    assert original == actual
    assert "SYNTHETIC_NOT_RETAINED" not in json.dumps(actual.to_dict())


@pytest.mark.parametrize("code", [0, 1, 2, 3, 10, 11, 12, 13, 15, -9])
def test_inconsistent_or_failed_exit_preserves_findings(report, tmp_path, code):
    result = read(tmp_path, report, code)
    assert result.status == ScanStatus.PARTIAL
    assert result.diagnostic == Diagnostic.EXECUTION_FAILED
    assert len(result.findings) == 2


@pytest.mark.parametrize("code", [1, 2, 3, 11, 14, -9, True, "0"])
def test_empty_failed_exit(tmp_path, code):
    result = read(tmp_path, [], code)
    assert result.status == ScanStatus.FAILED


@pytest.mark.parametrize("raw", [b"{", b"{}", b"null", b"[NaN]", b'[{"ident":"a","ident":"b"}]', b"\xff"])
def test_invalid_json(tmp_path, raw):
    path = tmp_path / "input.json"
    path.write_bytes(raw)
    result = zizmor.read_zizmor_json(path, exit_code=0)
    assert result.status == ScanStatus.FAILED
    assert result.diagnostic == Diagnostic.REPORT_INVALID


def test_missing_report(tmp_path):
    result = zizmor.read_zizmor_json(tmp_path / "missing.json", exit_code=0)
    assert result.diagnostic == Diagnostic.REPORT_UNREADABLE
    assert result.status == ScanStatus.FAILED


def test_oversize_report(tmp_path, monkeypatch):
    monkeypatch.setattr(zizmor, "MAX_REPORT_BYTES", 4)
    result = read(tmp_path, ["large"], 0)
    assert result.status == ScanStatus.FAILED
    assert result.diagnostic == Diagnostic.REPORT_INVALID


def test_no_valid_records(tmp_path):
    result = read(tmp_path, [False, None, {}])
    assert result.status == ScanStatus.FAILED
    assert not result.findings
