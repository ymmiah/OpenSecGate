"""Acceptance tests for the OSV source scan JSON adapter."""

import json
from pathlib import Path

import pytest

from opensecgate.adapters import osv
from opensecgate.models import Diagnostic, ScanOutcome, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "osv"


def read(tmp_path, data, exit_code=1, repository_root=None):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(data), encoding="utf-8")
    return osv.read_osv_json(report, exit_code=exit_code, repository_root=repository_root)


@pytest.fixture
def report():
    return {
        "experimental_config": {"licenses": {"summary": False, "allowlist": None}},
        "results": [{
            "source": {"path": "requirements.txt", "type": "lockfile"},
            "packages": [{
                "package": {"name": "example", "version": "1.0", "ecosystem": "PyPI"},
                "vulnerabilities": [
                    {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-1000"]},
                    {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1000"]},
                ],
                "groups": [{
                    "ids": ["PYSEC-2026-1", "GHSA-aaaa-bbbb-cccc"],
                    "aliases": ["CVE-2026-1000"], "max_severity": "7.5",
                }],
            }],
        }],
    }


def package(report):
    return report["results"][0]["packages"][0]


def group(report):
    return package(report)["groups"][0]


def test_actual_positive_fixture():
    outcome = osv.read_osv_json(FIXTURES / "positive.json", exit_code=1)
    assert outcome.status == ScanStatus.SUCCESS
    assert len(outcome.findings) == 9
    assert {f.package_ecosystem for f in outcome.findings} == {"npm", "PyPI"}
    assert {f.file_path for f in outcome.findings} == {"requirements.txt", "package-lock.json"}
    assert len({f.finding_id for f in outcome.findings}) == 9
    assert all(f.category == "dependency" and f.scanner == "osv-scanner" for f in outcome.findings)
    assert ScanOutcome.from_dict(outcome.to_dict()) == outcome


def test_actual_clean_fixture():
    outcome = osv.read_osv_json(FIXTURES / "clean.json", exit_code=0)
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings == ()
    assert outcome.diagnostic is None


def test_grouped_advisory_ids(report, tmp_path):
    finding, = read(tmp_path, report).findings
    assert finding.rule_id == "GHSA-aaaa-bbbb-cccc"
    assert finding.vulnerability_ids == ("CVE-2026-1000", "GHSA-aaaa-bbbb-cccc", "PYSEC-2026-1")
    assert finding.severity == Severity.HIGH
    assert finding.package_name == "example"
    assert finding.package_version == "1.0"


def test_order_invariance_and_redaction(report, tmp_path):
    first = read(tmp_path, report).findings[0]
    package(report)["vulnerabilities"].reverse()
    group(report)["ids"].reverse()
    group(report)["aliases"].append("PYSEC-2026-1")
    package(report)["package"]["purl"] = "DO_NOT_RETAIN"
    package(report)["vulnerabilities"][0]["details"] = "DO_NOT_RETAIN"
    package(report)["vulnerabilities"][0]["references"] = [{"url": "DO_NOT_RETAIN"}]
    second = read(tmp_path, report).findings[0]
    assert first == second
    assert "DO_NOT_RETAIN" not in json.dumps(second.to_dict())


@pytest.mark.parametrize(("score", "expected"), [
    ("0", Severity.UNKNOWN), ("0.0", Severity.UNKNOWN), ("0.1", Severity.LOW),
    ("3.9", Severity.LOW), ("4.0", Severity.MEDIUM), ("6.9", Severity.MEDIUM),
    ("7.0", Severity.HIGH), ("8.9", Severity.HIGH), ("9.0", Severity.CRITICAL),
    ("10.0", Severity.CRITICAL), ("-1.0", Severity.UNKNOWN), ("NaN", Severity.UNKNOWN),
    ("10.1", Severity.UNKNOWN), ("11", Severity.UNKNOWN), (None, Severity.UNKNOWN),
    (True, Severity.UNKNOWN), ("CVSS:3.1/AV:N", Severity.UNKNOWN),
])
def test_score_boundaries(report, tmp_path, score, expected):
    group(report)["max_severity"] = score
    assert read(tmp_path, report).findings[0].severity == expected


def test_no_score(report, tmp_path):
    group(report).pop("max_severity")
    assert read(tmp_path, report).findings[0].severity == Severity.UNKNOWN


def test_scoped_npm_identity(report, tmp_path):
    package(report)["package"].update(name="@scope/example", ecosystem="npm", version="1.2.3-beta.1")
    finding, = read(tmp_path, report).findings
    assert finding.package_name == "@scope/example"
    assert finding.package_ecosystem == "npm"
    assert finding.package_version == "1.2.3-beta.1"


@pytest.mark.parametrize(("key", "value"), [
    ("ecosystem", "Maven"), ("ecosystem", []), ("name", "../unsafe"),
    ("name", ""), ("name", "a/b"), ("version", ""), ("version", True),
    ("version", "https://unsafe.invalid/token"),
])
def test_invalid_package_fields(report, tmp_path, key, value):
    package(report)["package"][key] = value
    assert read(tmp_path, report).status == ScanStatus.FAILED


@pytest.mark.parametrize("path", [
    "../secret", "src/../secret", "/outside/secret", "C:\\Users\\secret",
    "file:///secret", "src//secret", "src/%2e%2e/secret", "src/./secret", "/repo",
])
def test_unsafe_location_preserved_as_partial(report, tmp_path, path):
    report["results"][0]["source"]["path"] = path
    outcome = read(tmp_path, report, repository_root="/repo")
    assert outcome.status == ScanStatus.PARTIAL
    assert outcome.findings[0].file_path is None
    assert outcome.diagnostic == Diagnostic.INCOMPLETE_REPORT


def test_absolute_inside_root(report, tmp_path):
    report["results"][0]["source"]["path"] = "/repo/requirements.txt"
    outcome = read(tmp_path, report, repository_root="/repo")
    assert outcome.status == ScanStatus.SUCCESS
    assert outcome.findings[0].file_path == "requirements.txt"


def test_absolute_without_root(report, tmp_path):
    report["results"][0]["source"]["path"] = "/repo/requirements.txt"
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert outcome.findings[0].file_path is None


def test_missing_location(report, tmp_path):
    report["results"][0]["source"].pop("path")
    assert read(tmp_path, report).findings[0].file_path is None


def test_same_advisory_different_package(report, tmp_path):
    other = json.loads(json.dumps(package(report)))
    other["package"]["version"] = "2.0"
    report["results"][0]["packages"].append(other)
    outcome = read(tmp_path, report)
    assert len(outcome.findings) == 2
    assert len({finding.finding_id for finding in outcome.findings}) == 2


@pytest.mark.parametrize("groups", [[], None, "bad", [{"ids": ["UNKNOWN-ID"]}]])
def test_missing_or_invalid_group_recovers_advisories(report, tmp_path, groups):
    package(report)["groups"] = groups
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 2
    assert all(f.severity == Severity.UNKNOWN for f in outcome.findings)


def test_duplicate_group_is_partial(report, tmp_path):
    package(report)["groups"].append(group(report))
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 1


def test_malformed_neighbour_preserves_valid_package(report, tmp_path):
    report["results"][0]["packages"].append({"package": "bad"})
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 1


@pytest.mark.parametrize("exit_code", [2, 127, 128, 129, 130, -9, True])
def test_process_failure(report, tmp_path, exit_code):
    outcome = read(tmp_path, report, exit_code)
    assert outcome.status != ScanStatus.SUCCESS
    assert outcome.diagnostic == Diagnostic.EXECUTION_FAILED


def test_exit_one_empty_is_failure(tmp_path):
    data = json.loads((FIXTURES / "clean.json").read_text())
    outcome = read(tmp_path, data, exit_code=1)
    assert outcome.status == ScanStatus.FAILED
    assert outcome.diagnostic == Diagnostic.EXECUTION_FAILED


def test_failed_clean_report(tmp_path):
    data = json.loads((FIXTURES / "clean.json").read_text())
    assert read(tmp_path, data, exit_code=129).status == ScanStatus.FAILED


def test_all_packages_without_advisories(report, tmp_path):
    package(report).pop("groups")
    package(report).pop("vulnerabilities")
    assert read(tmp_path, report, exit_code=0).status == ScanStatus.SUCCESS


@pytest.mark.parametrize("payload", [None, [], {}, {"results": []},
                                      {"results": None, "experimental_config": {}}])
def test_invalid_envelope(tmp_path, payload):
    assert read(tmp_path, payload, 0).status == ScanStatus.FAILED


@pytest.mark.parametrize("raw", [b"{", b"\xff", b'{"results":[],"results":[]}', b"NaN"])
def test_invalid_json(tmp_path, raw):
    path = tmp_path / "invalid.json"
    path.write_bytes(raw)
    assert osv.read_osv_json(path, exit_code=0).diagnostic == Diagnostic.REPORT_INVALID


def test_image_scan_unsupported(report, tmp_path):
    report["image_metadata"] = {}
    assert read(tmp_path, report).diagnostic == Diagnostic.UNSUPPORTED_FORMAT


def test_empty_license_violations_are_not_a_vulnerability_scan(report, tmp_path):
    package(report)["license_violations"] = ["GPL-3.0-only"]
    assert read(tmp_path, report).status == ScanStatus.PARTIAL


def test_unsupported_source(report, tmp_path):
    report["results"][0]["source"]["type"] = "image"
    assert read(tmp_path, report).status == ScanStatus.FAILED


def test_missing_and_oversized_report(tmp_path, monkeypatch):
    assert osv.read_osv_json(tmp_path / "missing", exit_code=0).diagnostic == (
        Diagnostic.REPORT_UNREADABLE
    )
    monkeypatch.setattr(osv, "MAX_REPORT_BYTES", 1)
    assert read(tmp_path, {}, 0).diagnostic == Diagnostic.REPORT_INVALID

def test_overlapping_alias_groups_are_partial(report, tmp_path):
    package(report)["groups"] = [
        {"ids": ["PYSEC-2026-1"], "aliases": ["CVE-2026-1000"], "max_severity": "7.5"},
        {"ids": ["GHSA-aaaa-bbbb-cccc"], "aliases": ["CVE-2026-1000"], "max_severity": "7.5"},
    ]
    outcome = read(tmp_path, report)
    assert outcome.status == ScanStatus.PARTIAL
    assert len(outcome.findings) == 2


def test_licence_summary_mode_cannot_return_clean(tmp_path):
    report = {"results": [], "experimental_config": {"licenses": {"summary": True}}}
    assert read(tmp_path, report, exit_code=0).status == ScanStatus.FAILED
