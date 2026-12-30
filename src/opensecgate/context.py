"""Represent known, unknown and inapplicable context without implicit defaults."""

from dataclasses import asdict, dataclass
from enum import StrEnum

from .dependency_context import (
    DependencyContext,
    DependencyRole,
    DependencyScope,
    DependencyScopeContext,
)
from .exploitation_context import ExploitationContext
from .import_context import ImportContext, ImportStatus
from .models import Category, Finding
from .secret_context import SecretContext, SecretLocation
from .workflow_context import WorkflowContext


class EvidenceState(StrEnum):
    KNOWN = "KNOWN"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True, slots=True)
class Evidence:
    state: EvidenceState
    value: bool | float | str | tuple[str, ...] | None
    reason: str

    def __post_init__(self):
        if not isinstance(self.state, EvidenceState):
            raise TypeError("Expected an EvidenceState")
        if (self.state == EvidenceState.KNOWN) != (self.value is not None):
            raise ValueError("Evidence value and state disagree")


@dataclass(frozen=True, slots=True)
class CveContext:
    cve: str
    kev_listed: Evidence
    epss_probability: Evidence
    epss_percentile: Evidence


@dataclass(frozen=True, slots=True)
class ExploitationEvidence:
    kev_listed: Evidence
    epss_state: EvidenceState
    cves: tuple[CveContext, ...] = ()


@dataclass(frozen=True, slots=True)
class WorkflowEvidence:
    write_permissions: Evidence
    risky_triggers: Evidence
    unpinned_actions: Evidence
    job_start_line: int | None = None


@dataclass(frozen=True, slots=True)
class FindingContext:
    finding_id: str
    dependency_role: Evidence
    dependency_scope: Evidence
    source_import: Evidence
    exploitation: ExploitationEvidence
    secret_location: Evidence
    workflow_privilege: WorkflowEvidence
    source_import_files: tuple[str, ...] = ()
    source_import_sites: tuple[tuple[str, int], ...] = ()

    def to_dict(self) -> dict:
        data = asdict(self)
        if data['workflow_privilege']['job_start_line'] is None:
            del data['workflow_privilege']['job_start_line']
        if not data['source_import_files']:
            del data['source_import_files']
        if not data['source_import_sites']:
            del data['source_import_sites']
        return data


_NA = Evidence(EvidenceState.NOT_APPLICABLE, None, "CATEGORY_NOT_APPLICABLE")
_MISSING = Evidence(EvidenceState.UNKNOWN, None, "MISSING_CONTEXT")


def _evidence(value, known_reason, unknown_reason=None):
    if value is None:
        reason = known_reason if unknown_reason is None else unknown_reason
        return Evidence(EvidenceState.UNKNOWN, None, reason)
    return Evidence(EvidenceState.KNOWN, value, known_reason)


def _role(context):
    if context is None:
        return _MISSING
    value = None if context.role == DependencyRole.UNKNOWN else context.role.value
    return _evidence(value, context.reason)


def _scope(context):
    if context is None:
        return _MISSING
    value = None if context.scope == DependencyScope.UNKNOWN else context.scope.value
    return _evidence(value, context.reason)


def _source_import(context):
    if context is None:
        return _MISSING
    value = (
        None if context.status == ImportStatus.UNKNOWN else context.status == ImportStatus.IMPORTED
    )
    return _evidence(value, context.reason)


def _secret(context):
    if context is None:
        return _MISSING
    value = None if context.location == SecretLocation.UNKNOWN else context.location.value
    return _evidence(value, context.reason)


def _exploitation(context):
    if context is None:
        return ExploitationEvidence(_MISSING, EvidenceState.UNKNOWN)
    rows = tuple(
        CveContext(
            cve.cve,
            _evidence(cve.kev_listed, "KEV_MEMBERSHIP", "NO_KEV_EVIDENCE"),
            _evidence(cve.epss, "EPSS_PROBABILITY", "NO_EPSS_SCORE"),
            _evidence(cve.percentile, "EPSS_PERCENTILE", "NO_EPSS_SCORE"),
        )
        for cve in context.cves
    )
    kev = _evidence(
        context.kev_listed, "KEV_MEMBERSHIP", "NO_KEV_EVIDENCE" if rows else "NO_CVE_ID"
    )
    # The summary describes availability. Each CVE keeps its independent state.
    epss = (
        EvidenceState.KNOWN
        if any(row.epss_probability.state == EvidenceState.KNOWN for row in rows)
        else EvidenceState.UNKNOWN
    )
    return ExploitationEvidence(kev, epss, rows)


def _workflow(context):
    if context is None:
        return WorkflowEvidence(_MISSING, _MISSING, _MISSING)
    privilege = context.privilege
    return WorkflowEvidence(
        _evidence(privilege.write_permissions, "DECLARED_WRITE_PERMISSIONS", privilege.status),
        _evidence(privilege.risky_triggers, "DECLARED_RISKY_TRIGGERS", privilege.status),
        _evidence(privilege.unpinned_actions, "DECLARED_ACTION_REFERENCES", privilege.status),
        privilege.job_start_line,
    )


def build_finding_context(
    finding: Finding,
    *,
    dependency_role: DependencyContext | None = None,
    dependency_scope: DependencyScopeContext | None = None,
    source_import: ImportContext | None = None,
    exploitation: ExploitationContext | None = None,
    secret_location: SecretContext | None = None,
    workflow_privilege: WorkflowContext | None = None,
    include_import_locations: bool = False,
) -> FindingContext:
    """Normalise observations for one finding before policy evaluation."""
    supplied = (
        dependency_role,
        dependency_scope,
        source_import,
        exploitation,
        secret_location,
        workflow_privilege,
    )
    if any(item is not None and item.finding_id != finding.finding_id for item in supplied):
        raise ValueError("Context evidence belongs to a different finding")

    dependency = finding.category == Category.DEPENDENCY
    return FindingContext(
        finding_id=finding.finding_id,
        dependency_role=_role(dependency_role) if dependency else _NA,
        dependency_scope=_scope(dependency_scope) if dependency else _NA,
        source_import=_source_import(source_import) if dependency else _NA,
        exploitation=_exploitation(exploitation)
        if dependency
        else ExploitationEvidence(_NA, EvidenceState.NOT_APPLICABLE),
        secret_location=_secret(secret_location) if finding.category == Category.SECRET else _NA,
        workflow_privilege=_workflow(workflow_privilege)
        if finding.category == Category.WORKFLOW
        else WorkflowEvidence(_NA, _NA, _NA),
        source_import_files=source_import.matched_files
        if include_import_locations and dependency and source_import is not None
        and source_import.status == ImportStatus.IMPORTED else (),
        source_import_sites=source_import.matched_sites
        if include_import_locations and dependency and source_import is not None
        and source_import.status == ImportStatus.IMPORTED else (),
    )
