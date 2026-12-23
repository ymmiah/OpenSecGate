import json

import pytest

from opensecgate.context import Evidence, EvidenceState, build_finding_context
from opensecgate.dependency_context import DependencyContext, DependencyRole, RoleReason
from opensecgate.exploitation_context import CveEvidence, ExploitationContext
from opensecgate.import_context import ImportContext, ImportStatus
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.secret_context import SecretContext, SecretLocation
from opensecgate.workflow_context import WorkflowContext, WorkflowPrivilege


def _finding(category):
    scanner = {
        Category.CODE: Scanner.SEMGREP,
        Category.DEPENDENCY: Scanner.OSV,
        Category.SECRET: Scanner.GITLEAKS,
        Category.WORKFLOW: Scanner.ZIZMOR,
    }[category]
    return Finding(
        scanner=scanner,
        category=category,
        rule_id="SYNTHETIC-EXAMPLE",
        severity=Severity.MEDIUM,
        message="Potential secret detected."
        if category == Category.SECRET
        else "Synthetic finding.",
    )


@pytest.mark.parametrize("category", list(Category))
def test_missing_context_and_category_applicability(category):
    finding = _finding(category)
    context = build_finding_context(finding)
    assert context.finding_id == finding.finding_id
    for evidence, applicable in (
        (context.dependency_role, Category.DEPENDENCY),
        (context.dependency_scope, Category.DEPENDENCY),
        (context.source_import, Category.DEPENDENCY),
        (context.exploitation.kev_listed, Category.DEPENDENCY),
        (context.secret_location, Category.SECRET),
        (context.workflow_privilege.write_permissions, Category.WORKFLOW),
    ):
        assert evidence.state == (
            EvidenceState.UNKNOWN if category == applicable else EvidenceState.NOT_APPLICABLE
        )
        assert evidence.value is None


def test_unknown_cannot_be_serialised_as_false_and_missing_reason_survives():
    finding = _finding(Category.DEPENDENCY)
    result = build_finding_context(
        finding,
        dependency_role=DependencyContext(
            finding.finding_id, None, DependencyRole.UNKNOWN, RoleReason.MISSING_SOURCE
        ),
        source_import=ImportContext(
            finding.finding_id, ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES"
        ),
    )
    encoded = json.loads(json.dumps(result.to_dict()))
    assert encoded["dependency_role"] == {
        "state": "UNKNOWN",
        "value": None,
        "reason": "MISSING_SOURCE",
    }
    assert encoded["source_import"]["state"] == "KNOWN"
    assert encoded["source_import"]["value"] is False
    assert encoded["secret_location"]["state"] == "NOT_APPLICABLE"


def test_zero_scores_and_missing_scores_keep_their_own_states():
    finding = _finding(Category.DEPENDENCY)
    source = ExploitationContext(
        finding.finding_id,
        (
            CveEvidence("CVE-2099-0001", False, 0, 0),
            CveEvidence("CVE-2099-0002", None, None, None),
        ),
    )
    evidence = build_finding_context(finding, exploitation=source).exploitation
    assert evidence.kev_listed.state == EvidenceState.UNKNOWN
    assert evidence.epss_state == EvidenceState.KNOWN
    assert evidence.cves[0].epss_probability.value == 0
    assert evidence.cves[0].epss_probability.state == EvidenceState.KNOWN
    assert evidence.cves[0].kev_listed.value is False
    assert evidence.cves[1].epss_probability.state == EvidenceState.UNKNOWN


def test_workflow_preserves_known_empty_triggers_and_partial_permissions():
    finding = _finding(Category.WORKFLOW)
    source = WorkflowContext(finding.finding_id, WorkflowPrivilege("PARTIAL", None, (), False))
    context = build_finding_context(finding, workflow_privilege=source)
    assert context.workflow_privilege.risky_triggers.value == ()
    assert context.workflow_privilege.risky_triggers.state == EvidenceState.KNOWN
    assert context.workflow_privilege.write_permissions.state == EvidenceState.UNKNOWN
    assert context.workflow_privilege.unpinned_actions.value is False
    assert context.exploitation.epss_state == EvidenceState.NOT_APPLICABLE


def test_reviewed_fixture_state_and_reject_mismatched_finding_identity():
    secret = _finding(Category.SECRET)
    context = SecretContext(secret.finding_id, SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE")
    record = build_finding_context(secret, secret_location=context)
    assert record.secret_location.value == "FIXTURE"
    assert record.secret_location.state == EvidenceState.KNOWN
    with pytest.raises(ValueError, match="different finding"):
        build_finding_context(_finding(Category.DEPENDENCY), secret_location=context)


@pytest.mark.parametrize(
    ("state", "value"),
    [
        (EvidenceState.KNOWN, None),
        (EvidenceState.UNKNOWN, False),
        (EvidenceState.NOT_APPLICABLE, "DIRECT"),
    ],
)
def test_inconsistent_state_and_value_are_rejected(state, value):
    with pytest.raises(ValueError, match="state disagree"):
        Evidence(state, value, "TEST")
