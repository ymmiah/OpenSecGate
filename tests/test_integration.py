"""Integration tests use the four checked-in scanner reports and their real exits."""

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from opensecgate.integration import ReportInput, combine_reports
from opensecgate.models import Diagnostic, Finding, Scanner, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures"
SCANNERS = tuple(Scanner)
COUNTS = (1, 9, 1, 2)
VERSIONS = ("1.189.0", "2.8.1", "8.30.1", "1.33.1")
EXITS = (0, 1, 23, 14)


def reports(label="positive"):
    return [
        ReportInput(
            scanner=scanner,
            version=VERSIONS[i],
            path=FIXTURES / folder / f"{label}.{suffix}",
            exit_code=EXITS[i] if label == "positive" else 0,
        )
        for i, (scanner, folder, suffix) in enumerate(
            zip(
                SCANNERS,
                ("semgrep", "osv", "gitleaks", "zizmor"),
                ("sarif", "json", "json", "json"),
                strict=True,
            )
        )
    ]


def changed(source, tmp_path, data):
    path = tmp_path / f"{source.scanner}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return replace(source, path=path)


def test_all_four_keep_source_versions_exits_and_stable_references():
    result = combine_reports(reports())
    assert result.status == ScanStatus.SUCCESS and not result.is_clean
    assert result.duplicate_count == 0 and not result.conflicting_ids
    assert len(result.findings) == len({f.finding_id for f in result.findings}) == 13
    assert tuple(scan.scanner for scan in result.scans) == SCANNERS
    assert tuple(scan.version for scan in result.scans) == VERSIONS
    assert tuple(scan.exit_code for scan in result.scans) == EXITS
    assert tuple(len(scan.finding_indexes) for scan in result.scans) == COUNTS
    for scan in result.scans:
        assert scan.diagnostic is None
        assert all(result.findings[i].scanner == scan.scanner for i in scan.finding_indexes)
    wire = json.loads(json.dumps(result.to_dict()))
    assert wire["schema_version"] == 1
    assert wire["finding_count"] == 13
    assert not wire["is_clean"]
    assert tuple(map(Finding.from_dict, wire["findings"])) == result.findings
    assert {item.category for item in result.findings} == {
        "code",
        "dependency",
        "secret",
        "workflow",
    }
    assert any(
        f.severity == Severity.UNKNOWN and f.scanner == Scanner.GITLEAKS for f in result.findings
    )
    assert any("CVE-2021-23337" in f.vulnerability_ids for f in result.findings)


def test_full_clean_scan_and_serialisation():
    result = combine_reports(reports("clean"))
    assert result.status == ScanStatus.SUCCESS and result.is_clean
    assert result.to_dict()["finding_count"] == 0
    assert all(scan.status == ScanStatus.SUCCESS for scan in result.scans)
    assert not result.findings


@pytest.mark.parametrize("index", range(4))
def test_one_finding_source_among_clean_reports(index):
    batch = reports("clean")
    batch[index] = reports()[index]
    result = combine_reports(batch)
    assert result.status == ScanStatus.SUCCESS
    assert not result.is_clean
    assert len(result.findings) == COUNTS[index]


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("label", ["clean", "positive"])
def test_missing_source_cannot_be_clean(index, label):
    batch = reports(label)
    del batch[index]
    result = combine_reports(iter(batch))
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    missing = result.scans[index]
    assert missing.scanner == SCANNERS[index]
    assert missing.status == ScanStatus.FAILED
    assert missing.diagnostic == Diagnostic.SCANNER_UNAVAILABLE
    assert missing.exit_code is None and missing.version is None
    assert len(result.findings) == (0 if label == "clean" else 13 - COUNTS[index])


def test_no_sources_is_failed():
    result = combine_reports([])
    assert result.status == ScanStatus.FAILED and not result.is_clean
    assert len(result.scans) == 4
    assert all(s.diagnostic == Diagnostic.SCANNER_UNAVAILABLE for s in result.scans)


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("payload", [None, b"", b"{", b"null", b"\xff", b'{"a":1,"a":2}'])
def test_unreadable_and_invalid_neighbours_do_not_erase_other_sources(index, payload, tmp_path):
    path = tmp_path / "report"
    if payload is not None:
        path.write_bytes(payload)
    batch = reports()
    batch[index] = replace(batch[index], path=path)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert len(result.findings) == 13 - COUNTS[index]
    scan = result.scans[index]
    assert scan.status == ScanStatus.FAILED
    assert scan.diagnostic == (
        Diagnostic.REPORT_UNREADABLE if payload is None else Diagnostic.REPORT_INVALID
    )


@pytest.mark.parametrize(
    ("index", "payload", "diagnostic"),
    [
        (0, {"version": "2.0.0", "runs": []}, Diagnostic.UNSUPPORTED_FORMAT),
        (1, {"image_metadata": {}, "results": []}, Diagnostic.UNSUPPORTED_FORMAT),
        (2, {"runs": []}, Diagnostic.REPORT_INVALID),
        (3, {"runs": []}, Diagnostic.REPORT_INVALID),
    ],
)
def test_unsupported_format(index, payload, diagnostic, tmp_path):
    batch = reports("clean")
    batch[index] = changed(batch[index], tmp_path, payload)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert result.scans[index].diagnostic == diagnostic


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("label", ["clean", "positive"])
def test_failed_scanner_exit_with_readable_report(index, label):
    batch = reports(label)
    batch[index] = replace(batch[index], exit_code=-9)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert result.scans[index].diagnostic == Diagnostic.EXECUTION_FAILED
    assert result.scans[index].exit_code == -9
    assert len(result.findings) == (0 if label == "clean" else 13)


def test_every_scanner_failed():
    result = combine_reports(replace(item, exit_code=127) for item in reports("clean"))
    assert result.status == ScanStatus.FAILED and not result.is_clean
    assert not result.findings


def test_missing_only_one_file_is_not_a_complete_clean_scan(tmp_path):
    batch = reports("clean")
    batch[2] = replace(batch[2], path=tmp_path / "missing")
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert not result.findings


def test_same_empty_array_cannot_stand_in_for_two_scanners():
    batch = reports("clean")
    batch[3] = replace(batch[3], path=batch[2].path)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert all(s.diagnostic == Diagnostic.UNSUPPORTED_FORMAT for s in result.scans[2:])


@pytest.mark.parametrize("index", range(4))
def test_repeated_report_is_counted_and_traceable(index):
    batch = reports()
    result = combine_reports([*batch, batch[index]])
    assert result.status == ScanStatus.SUCCESS
    assert len(result.findings) == 13
    assert len(result.scans) == 5
    assert result.duplicate_count == COUNTS[index]
    assert result.scans[index].finding_indexes == result.scans[index + 1].finding_indexes


def test_failure_of_a_repeated_report_is_still_visible():
    batch = reports("clean")
    result = combine_reports([*batch, replace(batch[0], exit_code=2)])
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert any(s.diagnostic == Diagnostic.EXECUTION_FAILED for s in result.scans)


def test_duplicate_and_differing_severity_are_distinct(tmp_path):
    batch = reports()
    sarif = json.loads(batch[0].path.read_text())
    item = sarif["runs"][0]["results"][0]
    sarif["runs"][0]["results"].extend([item, {**item, "level": "error"}])
    batch[0] = changed(batch[0], tmp_path, sarif)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert result.duplicate_count == 1
    assert len(result.conflicting_ids) == 1
    assert len(result.findings) == 14
    assert {f.severity for f in result.findings if f.finding_id in result.conflicting_ids} == {
        Severity.HIGH,
        Severity.MEDIUM,
    }
    assert len(result.scans[0].finding_indexes) == 3


def test_occurrences_survive_combination_and_reordering(tmp_path):
    batch = reports()
    secret = json.loads(batch[2].path.read_text())[0]
    batch[2] = changed(batch[2], tmp_path, [secret, secret])
    result = combine_reports(batch)
    assert sorted(f.occurrence_index for f in result.findings if f.scanner == Scanner.GITLEAKS) == [
        1,
        2,
    ]
    assert result.status == ScanStatus.SUCCESS and result.duplicate_count == 0
    assert result.to_dict() == combine_reports(reversed(batch)).to_dict()


def test_advisory_alias_conflict_keeps_both_versions(tmp_path):
    batch = reports()
    raw = json.loads(batch[1].path.read_text())
    raw["results"][0]["packages"][0]["groups"][0]["aliases"].append("OSV-SYNTHETIC-1")
    batch.append(changed(batch[1], tmp_path, raw))
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and len(result.conflicting_ids) == 1
    assert result.duplicate_count == 8 and len(result.findings) == 14
    assert result.to_dict() == combine_reports(reversed(batch)).to_dict()


def test_raw_text_and_invalid_secret_never_reach_combined_output(tmp_path):
    batch = reports()
    marker = "DONT_EXPORT_SYNTHETIC_CONTENT"
    raw = json.loads(batch[2].path.read_text())
    raw.append({**raw[0], "Secret": marker, "Match": marker})
    batch[2] = changed(batch[2], tmp_path, raw)
    sarif = json.loads(batch[0].path.read_text())
    sarif["runs"][0]["results"][0]["message"]["text"] = marker
    batch[0] = changed(batch[0], tmp_path, sarif)
    result = combine_reports(batch)
    wire = json.dumps(result.to_dict())
    assert marker not in wire and str(tmp_path) not in wire
    assert result.status == ScanStatus.PARTIAL and len(result.findings) == 13
    assert result.scans[2].diagnostic == Diagnostic.INCOMPLETE_REPORT


def test_original_repository_root_is_forwarded(tmp_path):
    batch = reports()
    data = json.loads(batch[2].path.read_text())
    data[0]["File"] = "/original/source/example.txt"
    batch[2] = changed(batch[2], tmp_path, data)
    assert combine_reports(batch, repository_root="/original/source") == combine_reports(reports())
    assert combine_reports(batch, repository_root="/different").status == ScanStatus.PARTIAL


@pytest.mark.parametrize(
    ("key", "value", "error"),
    [
        ("version", "unknown", ValueError),
        ("version", "", ValueError),
        ("version", None, ValueError),
        ("version", "1.2.3\nuntrusted", ValueError),
        ("scanner", "not-a-scanner", TypeError),
        ("path", None, TypeError),
        ("exit_code", False, TypeError),
        ("exit_code", "0", TypeError),
    ],
)
def test_bad_caller_metadata_is_rejected(key, value, error):
    with pytest.raises(error):
        replace(reports()[0], **{key: value})


def test_smoke_replay_writes_verifiable_output_and_summary(tmp_path):
    output, summary = tmp_path / "combined.json", tmp_path / "summary.md"
    script = FIXTURES.parents[1] / "scripts/check_combined_scanners.py"
    subprocess.run(
        [sys.executable, str(script), "--output", str(output)],
        env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
        cwd=tmp_path,
        timeout=30,
        check=True,
    )
    assert json.loads(output.read_text()) == combine_reports(reports()).to_dict()
    assert "13 synthetic findings" in summary.read_text()


@pytest.mark.parametrize(
    ("line", "exit_code", "redacted", "expected"),
    [
        (b"3:23AM WRN leaks found: 1", 23, True, True),
        (b"3:23AM WRN skipping error=missing", 0, True, False),
        (b"WRN skipped input\nWRN leaks found: 1", 23, True, False),
        (b"WRN leaks found: 1", 23, False, False),
        (b"WRN leaks found: 1", 1, True, False),
    ],
)
def test_synthetic_gitleaks_scope_check(monkeypatch, tmp_path, line, exit_code, redacted, expected):
    monkeypatch.syspath_prepend(str(FIXTURES.parents[1] / "scripts"))
    from check_combined_scanners import check_redacted_scan

    path = tmp_path / "synthetic.json"
    path.write_text(
        json.dumps([{"Secret": "REDACTED" if redacted else "marker", "Match": "REDACTED"}])
    )
    if expected:
        check_redacted_scan(path, line, exit_code)
    else:
        with pytest.raises(RuntimeError):
            check_redacted_scan(path, line, exit_code)


def test_one_artifact_with_two_names_is_not_two_clean_sources(tmp_path):
    batch = reports("clean")
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    first.write_text("[]")
    second.hardlink_to(first)
    batch[2] = replace(batch[2], path=first)
    batch[3] = replace(batch[3], path=second)
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL and not result.is_clean
    assert all(s.diagnostic == Diagnostic.UNSUPPORTED_FORMAT for s in result.scans[2:])


def test_directory_is_unreadable(tmp_path):
    batch = reports("clean")
    batch[0] = replace(batch[0], path=tmp_path)
    result = combine_reports(batch)
    assert result.scans[0].diagnostic == Diagnostic.REPORT_UNREADABLE
    assert result.status == ScanStatus.PARTIAL and not result.is_clean


def test_mixed_reports_deterministic_under_input_order_and_metadata_changes(tmp_path):
    batch = reports()
    raw = json.loads(batch[0].path.read_text())
    first = raw["runs"][0]["results"][0]
    first["locations"][0]["physicalLocation"]["region"]["endColumn"] = 30
    batch.append(changed(batch[0], tmp_path, raw))
    result = combine_reports(batch)
    assert result.status == ScanStatus.PARTIAL
    assert len(result.conflicting_ids) == 1 and result.duplicate_count == 0
    assert result.to_dict() == combine_reports(reversed(batch)).to_dict()


def test_duplicate_report_of_scan_with_different_version_keeps_both_version_records():
    batch = reports()
    result = combine_reports([*batch, replace(batch[0], version="1.190.0")])
    assert result.duplicate_count == 1 and len(result.findings) == 13
    assert [s.version for s in result.scans if s.scanner == Scanner.SEMGREP] == [
        "1.189.0",
        "1.190.0",
    ]
