"""Core boundary regressions using inert evidence, without running any scanner."""

from dataclasses import replace
from datetime import date

import pytest
from test_integration import reports

from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.exceptions import FindingValidationError
from opensecgate.integration import (
    CombinedReport,
    ScanSummary,
    ScanValidationError,
    combine_reports,
    validate_scan,
)
from opensecgate.models import Diagnostic, Finding, Scanner, ScanStatus


@pytest.mark.parametrize("control", ["\u0080", "\u0085", "\u009b", "\u009f"])
@pytest.mark.parametrize("field", ["rule_id", "message", "file_path", "vulnerability_ids"])
def test_common_model_rejects_c1_controls_in_text_and_paths(control, field):
    value = "synthetic" + control + "example"
    fields = {
        "scanner": "semgrep",
        "rule_id": "synthetic.rule",
        "category": "code",
        "severity": "LOW",
        "message": "Synthetic finding.",
        "file_path": "src/synthetic.py",
    }
    fields[field] = (value,) if field == "vulnerability_ids" else value
    with pytest.raises(FindingValidationError) as error:
        Finding(**fields)
    assert value not in str(error.value)


def _clean_direct_report():
    return CombinedReport(
        tuple(
            ScanSummary(scanner, "1.0.0", 0, ScanStatus.SUCCESS, None, ()) for scanner in Scanner
        ),
        (),
        (),
    )


def _alter_summary(report, **changes):
    return replace(report, scans=(replace(report.scans[0], **changes), *report.scans[1:]))


@pytest.mark.parametrize(
    "changes",
    [
        {"version": None},
        {"exit_code": -1},
        {"exit_code": True},
        {"status": "SUCCESS"},
        {"diagnostic": Diagnostic.REPORT_INVALID},
        {"finding_indexes": (0,)},
        {"finding_indexes": (True,)},
        {"version": "SYNTHETIC_PRIVATE_MARKER"},
    ],
)
def test_malformed_direct_report_cannot_export_false_clean(changes):
    report = _alter_summary(_clean_direct_report(), **changes)
    assert report.status == ScanStatus.FAILED
    assert report.is_clean is False
    with pytest.raises(ScanValidationError) as invalid:
        validate_scan(report)
    assert "SYNTHETIC_PRIVATE_MARKER" not in str(invalid.value)
    with pytest.raises(ScanValidationError):
        report.to_dict()
    with pytest.raises(ScanValidationError):
        _ = report.duplicate_count
    enriched = enrich_report(report, inputs=ContextInputs(as_of=date(2026, 12, 23)))
    assert not enriched.scan_report.is_clean
    with pytest.raises(ScanValidationError):
        enriched.to_dict()


def test_invalid_reference_is_not_a_valid_partial_serialisation():
    report = combine_reports(reports())
    malformed = _alter_summary(report, finding_indexes=())
    # One Semgrep finding remains, but its scan summary no longer references it.
    assert malformed.status == ScanStatus.PARTIAL
    assert not malformed.is_clean
    with pytest.raises(ScanValidationError, match="SCAN_FINDINGS_UNREFERENCED"):
        malformed.to_dict()


def test_shared_boundary_preserves_actual_clean_partial_failed_and_repeated_results():
    cases = [
        (reports("clean"), ScanStatus.SUCCESS, True, 0),
        (reports("clean")[:-1], ScanStatus.PARTIAL, False, 0),
        ([], ScanStatus.FAILED, False, 0),
        (reports() + reports()[:1], ScanStatus.SUCCESS, False, 1),
    ]
    for sources, status, clean, duplicates in cases:
        report = combine_reports(sources)
        validate_scan(report)
        assert report.status == status
        assert report.is_clean is clean
        assert report.duplicate_count == duplicates
        wire = report.to_dict()
        assert wire["status"] == status.value
        assert wire["is_clean"] is clean
        assert wire["duplicate_count"] == duplicates
        assert len(wire["scans"]) == len(report.scans)
