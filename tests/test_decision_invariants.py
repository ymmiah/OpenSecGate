"""Independent finite-domain score checks; entirely synthetic development inputs."""

from datetime import date
from itertools import product
from pathlib import Path

import pytest

from opensecgate.context import build_finding_context
from opensecgate.decision import Decision, evaluate_report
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
from opensecgate.models import Category, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import load_policy
from opensecgate.workflow_context import WorkflowContext, WorkflowPrivilege

ROOT = Path(__file__).resolve().parents[1]
DAY = date(2026, 12, 23)
AVAILABLE = Snapshot("AVAILABLE", "2026-12-22", "synthetic")
MISSING = Snapshot("MISSING")
CVE = "CVE-2099-0001"
BASE = {
    Severity.INFO: 0,
    Severity.LOW: 10,
    Severity.MEDIUM: 40,
    Severity.HIGH: 70,
    Severity.CRITICAL: 90,
    Severity.UNKNOWN: 40,
}
ROLES = (
    (DependencyRole.DIRECT, RoleReason.PIP_REQUESTED, 5),
    (DependencyRole.TRANSITIVE, RoleReason.PIP_RESOLVED, 0),
    (DependencyRole.UNKNOWN, RoleReason.MISSING_EVIDENCE, 0),
)
SCOPES = (
    (DependencyScope.PRODUCTION, ScopeReason.PIP_PRODUCTION_REPORT, 10),
    (DependencyScope.DEVELOPMENT, ScopeReason.PIP_DEVELOPMENT_ONLY, -10),
    (DependencyScope.UNKNOWN, RoleReason.MISSING_EVIDENCE, 0),
)
IMPORTS = (
    (ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND", 5),
    (ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES", 0),
    (ImportStatus.UNKNOWN, "NO_SOURCE_SCOPE", 0),
)
PROBABILITIES = ((None, 0), (0.0, 0), (0.0499, 0), (0.05, 1), (0.5, 10), (1.0, 20))


def _report(finding, context, exit_code, *, kev=None, epss=None):
    scans = tuple(
        ScanSummary(
            scanner,
            "1.0.0",
            exit_code if scanner == finding.scanner else 0,
            ScanStatus.SUCCESS,
            None,
            (0,) if scanner == finding.scanner else (),
        )
        for scanner in Scanner
    )
    return EnrichedReport(CombinedReport(scans, (finding,), ()), (context,), DAY, kev, epss)


def _expected(score, *, uncertain, override=False):
    if override or score >= 70:
        return Decision.BLOCK
    if uncertain or score >= 40:
        return Decision.WARN
    return Decision.PASS


@pytest.mark.parametrize("severity,base", BASE.items())
def test_dependency_finite_domain(severity, base):
    """486 combinations per base severity; an independent table of expected points."""
    policy = load_policy(ROOT / "policy.yml")
    finding = Finding(
        scanner=Scanner.OSV,
        category=Category.DEPENDENCY,
        rule_id=CVE,
        severity=severity,
        message="Synthetic development fixture.",
        file_path="requirements.txt",
        package_ecosystem="PyPI",
        package_name="synthetic-package",
        package_version="1.0.0",
        vulnerability_ids=(CVE,),
    )
    f_id = finding.finding_id
    checked = 0
    for role, scope, source, listed, probability in product(
        ROLES, SCOPES, IMPORTS, (True, False, None), PROBABILITIES
    ):
        context = build_finding_context(
            finding,
            dependency_role=DependencyContext(f_id, "requirements.txt", role[0], role[1]),
            dependency_scope=DependencyScopeContext(f_id, "requirements.txt", scope[0], scope[1]),
            source_import=ImportContext(f_id, source[0], source[1]),
            exploitation=ExploitationContext(
                f_id,
                (
                    CveEvidence(
                        CVE, listed, probability[0], None if probability[0] is None else 0.9
                    ),
                ),
            ),
        )
        report = _report(
            finding,
            context,
            1,
            kev=MISSING if listed is None else AVAILABLE,
            epss=AVAILABLE,
        )
        result = evaluate_report(report, policy)
        raw = base + role[2] + scope[2] + source[2] + probability[1]
        score = min(100, max(0, raw))
        uncertain = (
            severity == Severity.UNKNOWN
            or role[0] == DependencyRole.UNKNOWN
            or scope[0] == DependencyScope.UNKNOWN
            or source[0] == ImportStatus.UNKNOWN
            or listed is None
            or probability[0] is None
        )
        assert result.input_valid, result.reasons
        assert not result.is_clean and not result.scan_is_clean
        decision = result.findings[0]
        assert decision.raw_score == raw
        assert decision.score == score
        assert (
            decision.decision
            == result.decision
            == _expected(score, uncertain=uncertain, override=listed is True)
        )
        checked += 1
    assert checked == 486


@pytest.mark.parametrize(
    "severity,exit_code",
    [(Severity.INFO, 11), (Severity.LOW, 12), (Severity.MEDIUM, 13), (Severity.HIGH, 14)],
)
def test_workflow_finite_domain(severity, exit_code):
    """27 combinations of known positive, known negative and unknown declarations."""
    policy = load_policy(ROOT / "policy.yml")
    finding = Finding(
        scanner=Scanner.ZIZMOR,
        category=Category.WORKFLOW,
        rule_id="synthetic",
        severity=severity,
        message="Synthetic workflow fixture.",
        file_path=".github/workflows/synthetic.yml",
    )
    checked = 0
    for write, triggers, unpinned in product(
        (True, False, None),
        (("issue_comment", "pull_request_target"), (), None),
        (True, False, None),
    ):
        status = "PARTIAL" if None in (write, triggers, unpinned) else "COMPLETE"
        context = build_finding_context(
            finding,
            workflow_privilege=WorkflowContext(
                finding.finding_id, WorkflowPrivilege(status, write, triggers, unpinned)
            ),
        )
        result = evaluate_report(_report(finding, context, exit_code), policy)
        raw = BASE[severity] + 10 * (
            int(write is True) + int(bool(triggers)) + int(unpinned is True)
        )
        score = min(100, raw)
        assert result.input_valid, result.reasons
        assert result.findings[0].raw_score == raw
        assert result.findings[0].score == score
        assert result.decision == _expected(score, uncertain=None in (write, triggers, unpinned))
        checked += 1
    assert checked == 27
