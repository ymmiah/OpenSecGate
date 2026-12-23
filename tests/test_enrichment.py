import json
import subprocess
import sys
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest
from test_integration import reports

from opensecgate.context import EvidenceState
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import combine_reports
from opensecgate.models import Category, Scanner, ScanStatus

ROOT = Path(__file__).resolve().parents[1]
DAY = date(2026, 12, 23)


@pytest.fixture
def replay(tmp_path):
    path = tmp_path / "enrichment.json"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_context_enrichment.py"), "--output", str(path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=30,
    )
    return json.loads(path.read_text(encoding="utf-8"))


def test_saved_scanner_reports_exercise_all_six_signals(replay):
    evidence = replay["supplied_evidence"]
    scan = evidence["scan_report"]
    assert scan["status"] == "SUCCESS"
    assert scan["is_clean"] is False
    assert len(scan["findings"]) == len(evidence["contexts"]) == 13
    for finding, context in zip(scan["findings"], evidence["contexts"], strict=True):
        assert finding["finding_id"] == context["finding_id"]
        if finding["package_name"] == "requests":
            assert context["dependency_role"]["value"] == "DIRECT"
            assert context["dependency_scope"]["value"] == "PRODUCTION"
            assert context["source_import"]["value"] is True
            assert context["exploitation"]["kev_listed"]["value"] is False
            assert context["exploitation"]["epss_state"] == "KNOWN"
            assert all(
                row["epss_probability"]["value"] == 0 for row in context["exploitation"]["cves"]
            )
        if finding["category"] == "secret":
            assert context["secret_location"]["value"] == "FIXTURE"
        if finding["category"] == "workflow":
            assert context["workflow_privilege"]["write_permissions"]["value"] is True
        if finding["category"] == "code":
            assert context["dependency_role"]["state"] == "NOT_APPLICABLE"


def test_malformed_epss_and_missing_workflow_preserve_other_evidence(replay):
    supplied = replay["supplied_evidence"]
    degraded = replay["malformed_epss_and_missing_workflow"]
    assert supplied["scan_report"] == degraded["scan_report"]
    assert degraded["snapshots"]["epss"]["status"] == "INVALID"
    assert degraded["snapshots"]["kev"]["status"] == "AVAILABLE"
    for original, changed, finding in zip(
        supplied["contexts"], degraded["contexts"], supplied["scan_report"]["findings"], strict=True
    ):
        if finding["category"] == "dependency":
            assert changed["exploitation"]["epss_state"] == "UNKNOWN"
            assert changed["exploitation"]["kev_listed"] == original["exploitation"]["kev_listed"]
            assert changed["dependency_role"] == original["dependency_role"]
            assert changed["source_import"] == original["source_import"]
        elif finding["category"] == "workflow":
            assert changed["workflow_privilege"]["write_permissions"]["state"] == "UNKNOWN"
            assert changed["workflow_privilege"]["write_permissions"]["reason"] == "MISSING_SOURCE"
        else:
            assert changed == original


def test_unreadable_scanner_report_survives_as_partial(tmp_path):
    batch = [
        replace(item, path=tmp_path / "missing") if item.scanner == Scanner.OSV else item
        for item in reports()
    ]
    scan = combine_reports(batch)
    result = enrich_report(scan, inputs=ContextInputs(as_of=DAY))
    assert result.scan_report is scan
    assert result.scan_report.status == ScanStatus.PARTIAL
    assert result.scan_report.is_clean is False
    assert len(result.contexts) == 4
    assert result.epss is None


def test_clean_scan_stays_clean_without_fabricated_context():
    scan = combine_reports(reports("clean"))
    result = enrich_report(scan, inputs=ContextInputs(as_of=DAY))
    assert result.scan_report.is_clean is True
    assert result.contexts == ()
    assert result.to_dict()["snapshots"] == {"kev": None, "epss": None}


def test_repeated_finding_identity_preserves_order_and_occurrences():
    scan = combine_reports(reports())
    finding = next(f for f in scan.findings if f.category == Category.DEPENDENCY)
    conflicting = replace(finding, message="Synthetic conflicting detail.")
    replay = replace(
        scan, findings=(*scan.findings, conflicting), conflicting_ids=(finding.finding_id,)
    )
    result = enrich_report(replay, inputs=ContextInputs(as_of=DAY))
    assert [ctx.finding_id for ctx in result.contexts] == [f.finding_id for f in replay.findings]
    assert result.contexts[-1].dependency_scope.state == EvidenceState.UNKNOWN
    assert result.scan_report.status == ScanStatus.PARTIAL
