"""Synthetic acceptance tests for the common evidence contract."""

import hashlib
import json
from dataclasses import FrozenInstanceError, replace

import pytest

from opensecgate.exceptions import FindingValidationError
from opensecgate.models import Category, Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus


def example(**changes):
    fields = {
        "scanner": "semgrep",
        "rule_id": "example.rule",
        "category": "code",
        "severity": "HIGH",
        "message": "Synthetic example finding.",
        "file_path": "src/example.py",
        "line_number": 12,
        "column_number": 3,
    }
    return Finding(**(fields | changes))


@pytest.mark.parametrize(
    ("scanner", "category", "message"),
    [
        ("semgrep", "code", "Synthetic code finding."),
        ("osv-scanner", "dependency", "Synthetic dependency finding."),
        ("gitleaks", "secret", "Potential secret detected."),
        ("zizmor", "workflow", "Synthetic workflow finding."),
    ],
)
def test_all_scanner_categories(scanner, category, message):
    finding = example(scanner=scanner, category=category, message=message)
    assert finding.scanner == Scanner(scanner)
    assert finding.category == Category(category)
    assert finding.finding_id.startswith("v1:")
    assert len(finding.finding_id) == 67


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"])
def test_allowed_severity(severity):
    assert example(severity=severity).severity.value == severity


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("scanner", "other"),
        ("scanner", True),
        ("category", "workflow"),
        ("severity", "high"),
        ("severity", None),
        ("rule_id", ""),
        ("rule_id", 17),
        ("message", "   "),
        ("message", "a\nb"),
        ("message", "\ud800"),
        ("line_number", 0),
        ("line_number", -1),
        ("line_number", True),
        ("line_number", 1.0),
        ("column_number", 0),
        ("occurrence_index", False),
        ("file_path", "/etc/passwd"),
        ("file_path", "../outside.py"),
        ("file_path", "a/../b.py"),
        ("file_path", "a//b.py"),
        ("file_path", "C:/private.py"),
        ("file_path", "a\\b.py"),
        ("vulnerability_ids", "CVE-EXAMPLE"),
        ("vulnerability_ids", [42]),
        ("metadata", {"Secret": "synthetic-not-a-real-secret"}),
        ("metadata", {"end_line": True}),
        ("metadata", {"end_line": 1}),
        ("metadata", {"end_column": 1}),
        ("metadata", {"end_line": 12, "end_column": 2}),
        ("package_name", "not-a-code-package"),
    ],
)
def test_invalid_fields(field, value):
    with pytest.raises(FindingValidationError):
        example(**{field: value})


@pytest.mark.parametrize("field", ["scanner", "rule_id", "category", "severity", "message"])
def test_required_wire_fields(field):
    data = example().to_dict()
    del data[field]
    with pytest.raises(FindingValidationError, match=field):
        Finding.from_dict(data)


def test_optional_values_are_not_invented():
    finding = example(file_path=None, line_number=None, column_number=None, severity="UNKNOWN")
    assert finding.file_path is None
    assert finding.line_number is None
    assert finding.package_name is None
    assert finding.vulnerability_ids == ()
    assert dict(finding.metadata) == {}


def test_location_dependencies():
    with pytest.raises(FindingValidationError, match="line_number"):
        example(file_path=None, column_number=None)
    with pytest.raises(FindingValidationError, match="column_number"):
        example(line_number=None)


def test_dependency_identity_requires_package_name_for_details():
    with pytest.raises(FindingValidationError, match="package_name"):
        example(scanner="osv-scanner", category="dependency", package_version="1.0.0")


def test_identity_reference_vector():
    canonical = (
        '["opensecgate:finding:v1","semgrep","example.rule","src/example.py",'
        '12,3,null,null,null,null]'
    )
    expected = "v1:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert example().finding_id == expected
    assert example().finding_id == example().finding_id


def test_unicode_identity_reference_vector():
    canonical = (
        '["opensecgate:finding:v1","semgrep","example.rule","src/\\u00e9.py",'
        '12,3,null,null,null,null]'
    )
    expected = "v1:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert example(file_path="src/é.py").finding_id == expected


@pytest.mark.parametrize(
    "changes", [
        {"rule_id": "other.rule"}, {"file_path": "src/other.py"},
        {"line_number": 13}, {"column_number": 4}, {"occurrence_index": 1},
    ],
)
def test_identity_changes_for_distinct_occurrences(changes):
    assert example(**changes).finding_id != example().finding_id


def test_dependency_identity_fields():
    finding = example(
        scanner="osv-scanner", category="dependency", package_ecosystem="PyPI",
        package_name="example-package", package_version="1.0.0",
    )
    assert replace(finding, package_version="1.0.1").finding_id != finding.finding_id
    assert replace(finding, package_ecosystem="npm").finding_id != finding.finding_id


def test_severity_and_message_do_not_change_identity():
    assert example(severity="LOW", message="New description.").finding_id == example().finding_id


def test_json_round_trip_and_metadata_isolation():
    finding = example(metadata={"end_line": 15}, vulnerability_ids=["CVE-EXAMPLE"])
    restored = Finding.from_dict(json.loads(json.dumps(finding.to_dict())))
    assert restored == finding
    wire = finding.to_dict()
    wire["metadata"]["end_line"] = 99
    wire["vulnerability_ids"].append("GHSA-EXAMPLE")
    assert finding.metadata["end_line"] == 15
    assert finding.vulnerability_ids == ("CVE-EXAMPLE",)


def test_constructor_copies_mutable_inputs():
    metadata = {"end_line": 15}
    ids = ["CVE-EXAMPLE"]
    finding = example(metadata=metadata, vulnerability_ids=ids)
    metadata["end_line"] = 99
    ids.append("other")
    assert finding.metadata["end_line"] == 15
    assert finding.vulnerability_ids == ("CVE-EXAMPLE",)
    with pytest.raises(TypeError):
        finding.metadata["end_line"] = 99
    with pytest.raises(FrozenInstanceError):
        finding.rule_id = "changed"


@pytest.mark.parametrize("value", [None, "v1:" + "0" * 64, "bad"])
def test_wire_identity_rejected(value):
    data = example().to_dict()
    data["finding_id"] = value
    with pytest.raises(FindingValidationError, match="finding_id"):
        Finding.from_dict(data)


def test_unknown_wire_field_rejected():
    data = example().to_dict()
    data["extra"] = "unrecognised"
    with pytest.raises(FindingValidationError):
        Finding.from_dict(data)


def test_tampered_wire_identity_rejected():
    data = example().to_dict()
    data["line_number"] = 13
    with pytest.raises(FindingValidationError, match="finding_id"):
        Finding.from_dict(data)


def test_safe_secret_message_and_errors():
    marker = "synthetic-not-a-real-secret"
    with pytest.raises(FindingValidationError) as error:
        example(scanner="gitleaks", category="secret", message=marker)
    assert marker not in str(error.value)
    finding = example(scanner="gitleaks", category="secret", message="Potential secret detected.")
    with pytest.raises(FindingValidationError) as error:
        replace(finding, metadata={"Secret": marker})
    assert marker not in str(error.value)
    assert marker not in json.dumps(finding.to_dict())


def test_empty_success_is_distinct_from_failure():
    success = ScanOutcome("semgrep", "SUCCESS")
    failed = ScanOutcome("semgrep", "FAILED", diagnostic="REPORT_INVALID")
    partial = ScanOutcome("semgrep", "PARTIAL", [example()], "INCOMPLETE_REPORT")
    assert success.status == ScanStatus.SUCCESS
    assert failed.status == ScanStatus.FAILED
    assert failed.diagnostic == Diagnostic.REPORT_INVALID
    assert partial.findings == (example(),)
    for outcome in (success, failed, partial):
        assert ScanOutcome.from_dict(json.loads(json.dumps(outcome.to_dict()))) == outcome


@pytest.mark.parametrize(
    ("status", "diagnostic"), [("SUCCESS", "REPORT_INVALID"), ("FAILED", None),
                              ("PARTIAL", "arbitrary diagnostic text"), ("unknown", None)]
)
def test_invalid_outcomes(status, diagnostic):
    with pytest.raises(FindingValidationError):
        ScanOutcome("semgrep", status, diagnostic=diagnostic)


def test_outcome_rejects_wrong_scanner():
    with pytest.raises(FindingValidationError, match="findings"):
        ScanOutcome("zizmor", "SUCCESS", [example()])
