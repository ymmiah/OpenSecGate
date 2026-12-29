"""Unit-level policy decisions and adversarial evidence boundary checks."""

import json
from dataclasses import replace
from datetime import date
from decimal import localcontext
from pathlib import Path

import pytest

from opensecgate.context import Evidence, EvidenceState, build_finding_context
from opensecgate.decision import Decision, evaluate_policy_file, evaluate_report
from opensecgate.dependency_context import (
    DependencyContext,
    DependencyRole,
    DependencyScope,
    DependencyScopeContext,
    RoleReason,
    ScopeReason,
)
from opensecgate.enrichment import EnrichedReport
from opensecgate.exploitation_context import CveEvidence, ExploitationContext, Snapshot
from opensecgate.import_context import ImportContext, ImportStatus
from opensecgate.integration import CombinedReport, ScanSummary
from opensecgate.models import Category, Diagnostic, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import Policy, load_policy
from opensecgate.secret_context import SecretContext, SecretLocation
from opensecgate.workflow_context import WorkflowContext, WorkflowPrivilege

DAY = date(2026, 12, 23)
CVE = "CVE-2099-0001"
CVE2 = "CVE-2099-0002"
SNAPSHOT = Snapshot("AVAILABLE", "2026-12-22", "synthetic")


@pytest.fixture
def policy():
    return load_policy(Path(__file__).resolve().parents[1] / "policy.yml")


def _changed(policy, **fields):
    return Policy(**(policy.to_dict() | fields))


def _finding(category=Category.CODE, severity=Severity.LOW, *, ids=(), rule_id="SYNTHETIC"):
    scanner = dict(zip(Category, Scanner, strict=True))[category]
    identity = {}
    if category == Category.DEPENDENCY:
        identity = {
            "file_path": "requirements.txt",
            "package_ecosystem": "PyPI",
            "package_name": "synthetic",
            "package_version": "1.0.0",
        }
    elif category == Category.SECRET:
        identity = {"file_path": "app.py"}
    elif category == Category.WORKFLOW:
        identity = {"file_path": ".github/workflows/synthetic.yml"}
    return Finding(
        scanner=scanner,
        category=category,
        rule_id=rule_id,
        severity=severity,
        message="Potential secret detected." if category == Category.SECRET else "Synthetic.",
        vulnerability_ids=ids,
        **identity,
    )


def _scan(findings):
    findings = tuple(findings)
    summaries = []
    for scanner in Scanner:
        indexes = tuple(i for i, item in enumerate(findings) if item.scanner == scanner)
        code = 0
        if indexes:
            if scanner == Scanner.GITLEAKS:
                code = 23
            if scanner == Scanner.OSV:
                code = 1
            if scanner == Scanner.ZIZMOR:
                exits = {
                    Severity.INFO: 11,
                    Severity.LOW: 12,
                    Severity.MEDIUM: 13,
                    Severity.HIGH: 14,
                }
                code = max(exits[findings[i].severity] for i in indexes)
        summaries.append(ScanSummary(scanner, "1.0.0", code, ScanStatus.SUCCESS, None, indexes))
    ids = [f.finding_id for f in findings]
    conflicts = tuple(sorted({identity for identity in ids if ids.count(identity) > 1}))
    return CombinedReport(tuple(summaries), findings, conflicts)


def _report(finding, context=None, *, kev=None, epss=None):
    context = build_finding_context(finding) if context is None else context
    return EnrichedReport(_scan([finding]), (context,), DAY, kev, epss)


def _dependency(
    finding,
    *,
    role=DependencyRole.TRANSITIVE,
    scope=DependencyScope.DEVELOPMENT,
    imported=False,
    cves=(),
):
    role_context = DependencyContext(
        finding.finding_id,
        None,
        role,
        RoleReason.PIP_REQUESTED if role == DependencyRole.DIRECT else RoleReason.PIP_RESOLVED,
    )
    scope_context = DependencyScopeContext(
        finding.finding_id,
        None,
        scope,
        ScopeReason.PIP_PRODUCTION_REPORT
        if scope == DependencyScope.PRODUCTION
        else ScopeReason.PIP_DEVELOPMENT_ONLY,
    )
    import_context = ImportContext(
        finding.finding_id,
        ImportStatus.IMPORTED if imported else ImportStatus.NO_STATIC_IMPORT,
        "STATIC_IMPORT_FOUND" if imported else "NO_MATCH_IN_SUPPLIED_FILES",
    )
    return build_finding_context(
        finding,
        dependency_role=role_context,
        dependency_scope=scope_context,
        source_import=import_context,
        exploitation=ExploitationContext(finding.finding_id, cves),
    )


def _codes(item):
    return {reason.code for reason in item.reasons}


@pytest.mark.parametrize(
    ("severity", "score", "decision"),
    [
        (Severity.INFO, 0, Decision.PASS),
        (Severity.LOW, 10, Decision.PASS),
        (Severity.MEDIUM, 40, Decision.WARN),
        (Severity.UNKNOWN, 40, Decision.WARN),
        (Severity.HIGH, 70, Decision.BLOCK),
        (Severity.CRITICAL, 90, Decision.BLOCK),
    ],
)
def test_all_severity_values(policy, severity, score, decision):
    result = evaluate_report(_report(_finding(severity=severity)), policy)
    assert result.input_valid and not result.is_clean
    assert result.decision == decision
    assert result.findings[0].score == result.findings[0].base_score == score
    assert result.findings[0].contributions == ()
    assert result.findings[0].unknown_evidence == ()


@pytest.mark.parametrize(
    ("severity", "decision"),
    [
        (Severity.LOW, Decision.PASS),
        (Severity.MEDIUM, Decision.WARN),
        (Severity.HIGH, Decision.WARN),
        (Severity.CRITICAL, Decision.BLOCK),
    ],
)
def test_inclusive_threshold_edges(policy, severity, decision):
    changed = _changed(
        policy,
        severity={"INFO": 0, "LOW": 39, "MEDIUM": 40, "HIGH": 69, "CRITICAL": 70, "UNKNOWN": 40},
    )
    assert evaluate_report(_report(_finding(severity=severity)), changed).decision == decision


@pytest.mark.parametrize(
    ("probability", "bonus"), [(0, 0), (0.0499, 0), (0.05, 1), (0.5, 10), (1, 20)]
)
def test_epss_points_use_deterministic_truncation(policy, probability, bonus):
    finding = _finding(Category.DEPENDENCY, Severity.MEDIUM, ids=(CVE,))
    context = _dependency(
        finding,
        scope=DependencyScope.PRODUCTION,
        cves=(CveEvidence(CVE, False, probability, 0.99),),
    )
    result = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy)
    assert result.input_valid
    item = result.findings[0]
    assert item.raw_score == 50 + bonus
    assert item.unknown_evidence == ()
    assert next(c for c in item.contributions if c.signal == "epss_probability").points == bonus


def test_max_epss_once_per_finding_not_percentile_or_sum(policy):
    finding = _finding(Category.DEPENDENCY, Severity.MEDIUM, ids=(CVE2, CVE, CVE))
    context = _dependency(
        finding, cves=(CveEvidence(CVE, False, 0.25, 0.99), CveEvidence(CVE2, False, 0.5, 0.75))
    )
    item = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy).findings[
        0
    ]
    assert item.raw_score == 40  # 40 severity - 10 development + 10 maximum EPSS
    assert item.unknown_evidence == ()
    assert item.decision == Decision.WARN


def test_partial_epss_preserves_known_value_and_uncertainty(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE, CVE2))
    context = _dependency(
        finding, cves=(CveEvidence(CVE, False, 0.25, 0.5), CveEvidence(CVE2, False, None, None))
    )
    item = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy).findings[
        0
    ]
    assert item.raw_score == 5
    assert item.decision == Decision.WARN
    assert "epss_probability" in item.unknown_evidence
    assert "UNKNOWN_CONTEXT" in _codes(item)


def test_dependency_adjustments_are_explainable_and_absence_never_discounts(policy):
    finding = _finding(Category.DEPENDENCY, Severity.HIGH, ids=(CVE,))
    rows = (CveEvidence(CVE, False, 0, 0),)
    baseline = _dependency(finding, cves=rows)
    direct = _dependency(finding, role=DependencyRole.DIRECT, imported=True, cves=rows)
    production = _dependency(finding, scope=DependencyScope.PRODUCTION, cves=rows)
    reports = [
        _report(finding, ctx, kev=SNAPSHOT, epss=SNAPSHOT) for ctx in (baseline, direct, production)
    ]
    items = [evaluate_report(report, policy).findings[0] for report in reports]
    assert [item.raw_score for item in items] == [60, 70, 80]
    assert [item.decision for item in items] == [Decision.WARN, Decision.BLOCK, Decision.BLOCK]
    assert [item.points for item in items[0].contributions] == [0, -10, 0, 0, 0]


def test_unknown_severity_alone_floors_warn_after_discount(policy):
    finding = _finding(Category.DEPENDENCY, Severity.UNKNOWN, ids=(CVE,))
    context = _dependency(finding, cves=(CveEvidence(CVE, False, 0, 0),))
    item = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy).findings[
        0
    ]
    assert item.score == 30
    assert item.unknown_evidence == ()
    assert item.decision == Decision.WARN
    assert "UNKNOWN_SEVERITY" in _codes(item)


def test_unknown_applicable_context_cannot_lower_or_clean_a_low_finding(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,))
    result = evaluate_report(_report(finding), policy)
    assert result.input_valid and not result.is_clean
    item = result.findings[0]
    assert item.score == 10
    assert item.decision == Decision.WARN
    assert item.unknown_evidence == (
        "dependency_role",
        "dependency_scope",
        "source_import",
        "kev_listed",
        "epss_probability",
    )


def test_kev_is_block_independent_of_all_weights_and_missing_epss(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE, CVE2))
    context = _dependency(
        finding, cves=(CveEvidence(CVE, False, None, None), CveEvidence(CVE2, True, None, None))
    )
    extreme = _changed(
        policy,
        thresholds={"warn": 50, "block": 100},
        severity={"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0, "UNKNOWN": 50},
        context_weights={
            key: -100 if key == "dependency_development" else 0 for key in policy.context_weights
        },
    )
    result = evaluate_report(
        _report(finding, context, kev=SNAPSHOT, epss=Snapshot("INVALID")), extreme
    )
    assert result.input_valid
    item = result.findings[0]
    assert item.raw_score == -100 and item.score == 0
    assert item.decision == Decision.BLOCK
    assert {"KEV_BLOCK", "SCORE_CLAMPED", "UNKNOWN_CONTEXT"} <= _codes(item)


@pytest.mark.parametrize(
    ("location", "reason", "expected"),
    [
        (SecretLocation.APPLICATION, "APPLICATION_PATH", Decision.BLOCK),
        (SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE", Decision.WARN),
        (SecretLocation.UNKNOWN, "MISSING_LOCATION", Decision.WARN),
    ],
)
def test_secret_location_is_not_an_exemption(policy, location, reason, expected):
    finding = _finding(Category.SECRET, Severity.LOW)
    context = build_finding_context(
        finding, secret_location=SecretContext(finding.finding_id, location, reason)
    )
    item = evaluate_report(_report(finding, context), policy).findings[0]
    assert item.raw_score == 10
    assert item.decision == expected
    assert (
        "LIVE_SECRET_BLOCK" if location == SecretLocation.APPLICATION else "SECRET_REVIEW"
    ) in _codes(item)
    assert all(c.points == 0 for c in item.contributions)


@pytest.mark.parametrize("events", [("issue_comment",), ("issue_comment", "pull_request_target")])
def test_workflow_bonus_once_per_indicator(policy, events):
    finding = _finding(Category.WORKFLOW, Severity.MEDIUM)
    context = build_finding_context(
        finding,
        workflow_privilege=WorkflowContext(
            finding.finding_id, WorkflowPrivilege("AVAILABLE", True, events, True)
        ),
    )
    item = evaluate_report(_report(finding, context), policy).findings[0]
    assert item.score == 70
    assert item.decision == Decision.BLOCK
    assert [c.points for c in item.contributions] == [10, 10, 10]


def test_empty_workflow_observations_are_known_and_zero(policy):
    finding = _finding(Category.WORKFLOW, Severity.LOW)
    context = build_finding_context(
        finding,
        workflow_privilege=WorkflowContext(
            finding.finding_id, WorkflowPrivilege("AVAILABLE", False, (), False)
        ),
    )
    item = evaluate_report(_report(finding, context), policy).findings[0]
    assert item.decision == Decision.PASS and item.raw_score == 10
    assert item.unknown_evidence == ()
    assert [c.points for c in item.contributions] == [0, 0, 0]


def test_raw_upper_score_and_clamped_score_remain_distinct(policy):
    finding = _finding(Category.WORKFLOW, Severity.HIGH)
    aggressive = _changed(
        policy,
        context_weights=policy.to_dict()["context_weights"]
        | {
            "workflow_write_permissions": 20,
            "workflow_risky_triggers": 20,
            "workflow_unpinned_actions": 20,
        },
    )
    context = build_finding_context(
        finding,
        workflow_privilege=WorkflowContext(
            finding.finding_id, WorkflowPrivilege("AVAILABLE", True, ("workflow_run",), True)
        ),
    )
    item = evaluate_report(_report(finding, context), aggressive).findings[0]
    assert item.raw_score == 130 and item.score == 100
    assert "SCORE_CLAMPED" in _codes(item)


def test_successful_empty_vs_incomplete_empty(policy):
    empty = EnrichedReport(_scan([]), (), DAY, None, None)
    passed = evaluate_report(empty, policy)
    assert passed.is_clean and passed.input_valid and passed.scan_is_clean
    assert passed.decision == Decision.PASS
    missing = replace(empty.scan_report, scans=empty.scan_report.scans[:-1])
    blocked = evaluate_report(replace(empty, scan_report=missing), policy)
    assert blocked.input_valid and not blocked.is_clean and not blocked.scan_is_clean
    assert blocked.decision == Decision.BLOCK and "SCAN_INCOMPLETE" in _codes(blocked)


def test_partial_scan_preserves_valid_finding_decisions(policy):
    report = _report(_finding(severity=Severity.LOW))
    scans = report.scan_report.scans
    degraded = replace(scans[-1], status=ScanStatus.FAILED, diagnostic=Diagnostic.REPORT_INVALID)
    outcome = evaluate_report(
        replace(report, scan_report=replace(report.scan_report, scans=(*scans[:-1], degraded))),
        policy,
    )
    assert outcome.input_valid and outcome.decision == Decision.BLOCK
    assert outcome.findings[0].decision == Decision.PASS
    assert outcome.scan_status == ScanStatus.PARTIAL
    assert outcome.scans[-1].diagnostic == Diagnostic.REPORT_INVALID


def test_conflicting_identity_keeps_order_and_blocks(policy):
    first = _finding(severity=Severity.LOW)
    second = replace(first, severity=Severity.HIGH)
    report = EnrichedReport(
        _scan([first, second]), tuple(map(build_finding_context, (first, second))), DAY, None, None
    )
    outcome = evaluate_report(report, policy)
    assert outcome.input_valid and outcome.decision == Decision.BLOCK
    assert [item.position for item in outcome.findings] == [0, 1]
    assert [item.decision for item in outcome.findings] == [Decision.PASS, Decision.BLOCK]
    assert outcome.conflicting_ids == (first.finding_id,)


def test_duplicate_report_references_do_not_inflate_finding_results(policy):
    report = _report(_finding())
    scan = report.scan_report
    more = replace(scan, scans=(*scan.scans, scan.scans[0]))
    outcome = evaluate_report(replace(report, scan_report=more), policy)
    assert outcome.input_valid and outcome.decision == Decision.PASS
    assert len(outcome.findings) == 1 and len(outcome.scans) == 5
    assert outcome.scans[0].finding_indexes == outcome.scans[-1].finding_indexes


@pytest.mark.parametrize("bad", [True, -1, 99, "0"])
def test_bad_scanner_reference_cannot_appear_clean(policy, bad):
    report = _report(_finding())
    scan = report.scan_report
    scans = (replace(scan.scans[0], finding_indexes=(bad,)), *scan.scans[1:])
    outcome = evaluate_report(replace(report, scan_report=replace(scan, scans=scans)), policy)
    assert not outcome.input_valid and outcome.decision == Decision.BLOCK
    assert "SCAN_INVALID" in _codes(outcome)


@pytest.mark.parametrize(
    "snapshot",
    [
        Snapshot("AVAILABLE"),
        Snapshot("AVAILABLE", "2027-01-01", "synthetic"),
        Snapshot("FUTURE", "2026-12-22", "synthetic"),
        Snapshot("INVALID", "2026-12-22", "synthetic"),
        Snapshot("UNRECOGNIZED"),
    ],
)
def test_malformed_snapshot_blocks(policy, snapshot):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,))
    assert not evaluate_report(_report(finding, kev=snapshot), policy).input_valid


@pytest.mark.parametrize("value", [True, float("nan"), float("inf"), -0.01, 1.01, "0.5"])
def test_invalid_probability_not_scored(policy, value):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,))
    context = _dependency(finding, cves=(CveEvidence(CVE, False, value, 0.5),))
    outcome = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy)
    assert outcome.decision == Decision.BLOCK and not outcome.input_valid
    assert outcome.findings == ()


def test_forged_kev_summary_disagreement_is_blocked(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,))
    context = _dependency(finding, cves=(CveEvidence(CVE, True, 0, 0),))
    context = replace(
        context,
        exploitation=replace(
            context.exploitation, kev_listed=Evidence(EvidenceState.KNOWN, False, "KEV_MEMBERSHIP")
        ),
    )
    outcome = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy)
    assert not outcome.input_valid and outcome.decision == Decision.BLOCK
    assert "CONTEXT_INVALID" in _codes(outcome)


def test_context_id_mismatch_and_untrusted_reason_not_disclosed(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW)
    context = build_finding_context(finding)
    wrong = replace(context, finding_id="v1:" + "0" * 64)
    untrusted = replace(
        context, dependency_role=Evidence(EvidenceState.UNKNOWN, None, "FAKE_PRIVATE_VALUE")
    )
    for invalid in wrong, untrusted:
        result = evaluate_report(_report(finding, invalid), policy)
        assert result.decision == Decision.BLOCK and not result.input_valid
        assert "FAKE_PRIVATE_VALUE" not in json.dumps(result.to_dict())


def test_invalid_policy_file_or_object_even_after_clean_scan(policy, tmp_path):
    empty = EnrichedReport(_scan([]), (), DAY, None, None)
    invalid_file = tmp_path / "policy.yml"
    invalid_file.write_text("private_test_marker: 1\n", encoding="utf-8")
    for result in (
        evaluate_policy_file(empty, invalid_file),
        evaluate_policy_file(empty, tmp_path / "missing"),
        evaluate_report(empty, None),
    ):
        assert result.decision == Decision.BLOCK and not result.input_valid
        assert result.scan_is_clean and not result.is_clean
        assert result.policy_digest is None
        assert "POLICY_INVALID" in _codes(result)
        assert "private_test_marker" not in json.dumps(result.to_dict())


def test_unexpected_evaluation_failure_fails_closed(policy, monkeypatch):
    def fail(*args):
        raise RuntimeError("private_error_marker")

    monkeypatch.setattr("opensecgate.decision._evaluate_finding", fail)
    result = evaluate_report(_report(_finding()), policy)
    assert result.decision == Decision.BLOCK and not result.input_valid
    assert "EVALUATION_FAILED" in _codes(result)
    assert "private_error_marker" not in json.dumps(result.to_dict())


def test_deterministic_serialised_result_and_detached_output(policy):
    report = _report(_finding())
    first = evaluate_report(report, policy)
    second = evaluate_report(report, policy)
    assert json.dumps(first.to_dict(), sort_keys=True, allow_nan=False) == json.dumps(
        second.to_dict(), sort_keys=True, allow_nan=False
    )
    detached = first.to_dict()
    detached["findings"].clear()
    assert len(first.findings) == 1
    assert first.policy_digest == policy.digest


def test_partial_kev_positive_remains_a_finding_override(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE, CVE2))
    context = _dependency(
        finding, cves=(CveEvidence(CVE, None, None, None), CveEvidence(CVE2, True, None, None))
    )
    result = evaluate_report(_report(finding, context, kev=SNAPSHOT), policy)
    assert result.input_valid and result.decision == Decision.BLOCK
    assert "KEV_BLOCK" in _codes(result.findings[0])
    assert "kev_listed" in result.findings[0].unknown_evidence


def test_epss_rounding_cannot_depend_on_ambient_decimal_precision(policy):
    finding = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,))
    context = _dependency(finding, cves=(CveEvidence(CVE, False, 0.499, 0.5),))
    report = _report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT)
    normally = evaluate_report(report, policy)
    with localcontext() as decimal_context:
        decimal_context.prec = 1
        reduced = evaluate_report(report, policy)
    assert normally.to_dict() == reduced.to_dict()
    assert normally.findings[0].raw_score == 9


@pytest.mark.parametrize(
    "conflicting",
    [
        CveEvidence(CVE, False, 0.25, 0.5),  # KEV true vs false
        CveEvidence(CVE, None, 0.25, 0.5),  # KEV known vs unknown
        CveEvidence(CVE, True, 0.75, 0.5),  # EPSS score conflict
        CveEvidence(CVE, True, 0.25, 0.75),  # EPSS percentile conflict
        CveEvidence(CVE, True, None, None),  # EPSS known vs unknown
    ],
)
def test_same_cve_snapshot_cannot_disagree_between_findings(policy, conflicting):
    findings = (
        _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-A"),
        _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-B"),
    )
    rows = (CveEvidence(CVE, True, 0.25, 0.5), conflicting)
    contexts = tuple(
        _dependency(finding, cves=(row,)) for finding, row in zip(findings, rows, strict=True)
    )
    report = EnrichedReport(_scan(findings), contexts, DAY, SNAPSHOT, SNAPSHOT)
    result = evaluate_report(report, policy)
    assert result.decision == Decision.BLOCK and not result.input_valid
    assert result.findings == ()
    assert "CONTEXT_INVALID" in _codes(result)
    assert "CVE_EVIDENCE_CONFLICT" in result.reasons[0].message


@pytest.mark.parametrize(
    "row", [CveEvidence(CVE, True, 0.25, 0.5), CveEvidence(CVE, None, None, None)]
)
def test_same_cve_identical_snapshot_evidence_can_be_reused(policy, row):
    findings = (
        _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-A"),
        _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-B"),
    )
    contexts = tuple(_dependency(finding, cves=(row,)) for finding in findings)
    report = EnrichedReport(_scan(findings), contexts, DAY, SNAPSHOT, SNAPSHOT)
    result = evaluate_report(report, policy)
    expected = Decision.BLOCK if row.kev_listed else Decision.WARN
    assert result.input_valid and result.decision == expected
    assert [item.decision for item in result.findings] == [expected, expected]


@pytest.mark.parametrize(
    "changes",
    [
        {"package_ecosystem": "npm", "file_path": "package-lock.json"},
        {"package_ecosystem": "unsupported"},
        {"package_ecosystem": None, "package_name": None, "package_version": None},
        {"file_path": None},
        {"package_version": None},
        {"package_name": "bad package"},
        {"package_version": "bad version"},
    ],
)
def test_known_resolver_observation_requires_matching_identity_and_ecosystem(policy, changes):
    # Previous false PASS: MEDIUM (40) minus claimed development discount (10)
    # on an npm, unsupported or incomplete identity, with forged pip reasons.
    finding = replace(_finding(Category.DEPENDENCY, Severity.MEDIUM, ids=(CVE,)), **changes)
    context = _dependency(finding, cves=(CveEvidence(CVE, False, 0, 0),))
    result = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy)
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert not result.findings
    assert "CONTEXT_INVALID" in _codes(result)


@pytest.mark.parametrize("ecosystem", ["npm", "PyPI"])
def test_valid_resolver_reasons_match_supported_ecosystem(policy, ecosystem):
    finding = _finding(Category.DEPENDENCY, Severity.MEDIUM, ids=(CVE,))
    if ecosystem == "npm":
        finding = replace(finding, package_ecosystem="npm", file_path="package-lock.json")
    context = build_finding_context(
        finding,
        dependency_role=DependencyContext(
            finding.finding_id,
            finding.file_path,
            DependencyRole.TRANSITIVE,
            RoleReason.NPM_INDIRECT_ENTRY if ecosystem == "npm" else RoleReason.PIP_RESOLVED,
        ),
        dependency_scope=DependencyScopeContext(
            finding.finding_id,
            finding.file_path,
            DependencyScope.DEVELOPMENT,
            ScopeReason.NPM_DEVELOPMENT_ONLY
            if ecosystem == "npm"
            else ScopeReason.PIP_DEVELOPMENT_ONLY,
        ),
        source_import=ImportContext(
            finding.finding_id, ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES"
        ),
        exploitation=ExploitationContext(finding.finding_id, (CveEvidence(CVE, False, 0, 0),)),
    )
    result = evaluate_report(_report(finding, context, kev=SNAPSHOT, epss=SNAPSHOT), policy)
    assert result.input_valid and result.decision == Decision.PASS
    assert result.findings[0].score == 30


@pytest.mark.parametrize(
    "changes",
    [{"file_path": None}, {"package_ecosystem": "unsupported"}, {"package_name": "bad package"}],
)
def test_known_import_requires_supported_package_and_paired_source(policy, changes):
    finding = replace(_finding(Category.DEPENDENCY), **changes)
    context = build_finding_context(
        finding,
        source_import=ImportContext(
            finding.finding_id, ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES"
        ),
    )
    result = evaluate_report(_report(finding, context), policy)
    assert result.decision == Decision.BLOCK and not result.input_valid
    assert "IMPORT_IDENTITY_MISSING" in result.reasons[0].message


def test_import_signal_does_not_require_a_package_version(policy):
    finding = replace(_finding(Category.DEPENDENCY), package_version=None)
    context = build_finding_context(
        finding,
        source_import=ImportContext(
            finding.finding_id, ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND"
        ),
    )
    result = evaluate_report(_report(finding, context), policy)
    assert result.input_valid and result.decision == Decision.WARN
    assert result.findings[0].context.source_import.value is True


@pytest.mark.parametrize("conflict", ["scope", "role", "scope_unknown"])
def test_same_normalized_resolver_identity_cannot_disagree(policy, conflict):
    first = replace(
        _finding(Category.DEPENDENCY, Severity.MEDIUM, ids=(CVE,), rule_id="SYNTHETIC-A"),
        package_name="Synthetic-Pkg",
    )
    second = replace(
        _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-B"),
        package_name="synthetic_pkg",
    )
    rows = (CveEvidence(CVE, False, 0, 0),)
    context_a = _dependency(first, cves=rows)
    context_b = _dependency(
        second,
        cves=rows,
        scope=DependencyScope.PRODUCTION if conflict == "scope" else DependencyScope.DEVELOPMENT,
        role=DependencyRole.DIRECT if conflict == "role" else DependencyRole.TRANSITIVE,
    )
    if conflict == "scope_unknown":
        context_b = replace(
            context_b, dependency_scope=Evidence(EvidenceState.UNKNOWN, None, "MISSING_EVIDENCE")
        )
    report = EnrichedReport(_scan((first, second)), (context_a, context_b), DAY, SNAPSHOT, SNAPSHOT)
    result = evaluate_report(report, policy)
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "RESOLVER_EVIDENCE_CONFLICT" in result.reasons[0].message


@pytest.mark.parametrize("different_source", [False, True])
def test_resolver_repeat_consistent_and_different_sources_independent(policy, different_source):
    first = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-A")
    second = replace(
        first,
        rule_id="SYNTHETIC-B",
        file_path="other/requirements.txt" if different_source else first.file_path,
    )
    rows = (CveEvidence(CVE, False, 0, 0),)
    contexts = (
        _dependency(first, cves=rows),
        _dependency(
            second,
            cves=rows,
            scope=DependencyScope.PRODUCTION if different_source else DependencyScope.DEVELOPMENT,
        ),
    )
    report = EnrichedReport(_scan((first, second)), contexts, DAY, SNAPSHOT, SNAPSHOT)
    result = evaluate_report(report, policy)
    assert result.input_valid and result.decision == Decision.PASS
    assert [item.score for item in result.findings] == ([0, 20] if different_source else [0, 0])


def test_static_import_consistency_spans_versions_of_same_package(policy):
    first = _finding(Category.DEPENDENCY, Severity.LOW, ids=(CVE,), rule_id="SYNTHETIC-A")
    second = replace(first, rule_id="SYNTHETIC-B", package_version="2.0.0")
    rows = (CveEvidence(CVE, False, 0, 0),)
    contexts = (_dependency(first, cves=rows), _dependency(second, cves=rows, imported=True))
    result = evaluate_report(
        EnrichedReport(_scan((first, second)), contexts, DAY, SNAPSHOT, SNAPSHOT), policy
    )
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "IMPORT_EVIDENCE_CONFLICT" in result.reasons[0].message


def test_secret_location_conflicts_for_repeated_source(policy):
    first = _finding(Category.SECRET, Severity.LOW, rule_id="SYNTHETIC-A")
    second = replace(first, rule_id="SYNTHETIC-B")
    contexts = (
        build_finding_context(
            first,
            secret_location=SecretContext(
                first.finding_id, SecretLocation.APPLICATION, "APPLICATION_PATH"
            ),
        ),
        build_finding_context(
            second,
            secret_location=SecretContext(
                second.finding_id, SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE"
            ),
        ),
    )
    result = evaluate_report(
        EnrichedReport(_scan((first, second)), contexts, DAY, None, None), policy
    )
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "SECRET_LOCATION_CONFLICT" in result.reasons[0].message


def test_known_secret_location_requires_source_path(policy):
    finding = replace(_finding(Category.SECRET), file_path=None)
    context = build_finding_context(
        finding,
        secret_location=SecretContext(
            finding.finding_id, SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE"
        ),
    )
    result = evaluate_report(_report(finding, context), policy)
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "SECRET_LOCATION_MISSING" in result.reasons[0].message


def test_workflow_context_conflicts_for_repeated_source(policy):
    first = _finding(Category.WORKFLOW, Severity.LOW, rule_id="SYNTHETIC-A")
    second = replace(first, rule_id="SYNTHETIC-B")
    contexts = tuple(
        build_finding_context(
            finding,
            workflow_privilege=WorkflowContext(
                finding.finding_id, WorkflowPrivilege("AVAILABLE", writes, (), False)
            ),
        )
        for finding, writes in zip((first, second), (False, True), strict=True)
    )
    result = evaluate_report(
        EnrichedReport(_scan((first, second)), contexts, DAY, None, None), policy
    )
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "WORKFLOW_EVIDENCE_CONFLICT" in result.reasons[0].message


@pytest.mark.parametrize(
    "path",
    [None, "workflow.yml", ".github/workflows/sub/workflow.yml", ".github/workflows/workflow.txt"],
)
def test_known_workflow_privilege_requires_direct_paired_workflow_path(policy, path):
    finding = replace(_finding(Category.WORKFLOW), file_path=path)
    context = build_finding_context(
        finding,
        workflow_privilege=WorkflowContext(
            finding.finding_id, WorkflowPrivilege("AVAILABLE", False, (), False)
        ),
    )
    result = evaluate_report(_report(finding, context), policy)
    assert not result.input_valid and result.decision == Decision.BLOCK
    assert "WORKFLOW_SOURCE_INVALID" in result.reasons[0].message
