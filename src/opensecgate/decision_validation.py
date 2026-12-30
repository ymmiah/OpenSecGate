"""Internal validation at the boundary between evidence and the decision engine.

The scanner and enrichment modules expose frozen dataclasses, but not every
nested field is validated by those constructors. Recheck their structure here;
this does not establish that the original scans covered the intended scope.
"""

import re
from datetime import date
from math import isfinite

from .context import (
    CveContext,
    Evidence,
    EvidenceState,
    ExploitationEvidence,
    FindingContext,
    WorkflowEvidence,
)
from .dependency_context import (
    _NPM_NAME,
    _PYPI_NAME,
    RoleReason,
    ScopeReason,
    _matches,
    _pypi_name,
)
from .dependency_context import _VERSION as _PACKAGE_VERSION
from .enrichment import EnrichedReport
from .exploitation_context import Snapshot
from .import_context import _safe_label
from .models import Category

_SNAPSHOT_VERSION = re.compile(r"[a-zA-Z0-9_.-]{1,64}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.ASCII)
_RISKY_EVENTS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})
_SNAPSHOT_STATES = frozenset({"AVAILABLE", "MISSING", "UNREADABLE", "INVALID", "FUTURE", "STALE"})

# Evidence reasons are limited to the documented vocabulary of the context
# providers. Never copy a caller's arbitrary reason into an error or report.
_ROLE_KNOWN = {
    "DIRECT": frozenset({RoleReason.NPM_ROOT_DECLARATION, RoleReason.PIP_REQUESTED,
                         RoleReason.PIP_PROJECT_DECLARATION}),
    "TRANSITIVE": frozenset({RoleReason.NPM_INDIRECT_ENTRY, RoleReason.PIP_RESOLVED}),
}
_SCOPE_KNOWN = {
    "PRODUCTION": frozenset({ScopeReason.NPM_PRODUCTION_ENTRY, ScopeReason.PIP_PRODUCTION_REPORT,
                             ScopeReason.PIP_PROJECT_RUNTIME_DECLARATION}),
    "DEVELOPMENT": frozenset({ScopeReason.NPM_DEVELOPMENT_ONLY, ScopeReason.PIP_DEVELOPMENT_ONLY}),
}
_RESOLVER_UNKNOWN = frozenset(RoleReason) - frozenset().union(*_ROLE_KNOWN.values())
_WORKFLOW_UNKNOWN = frozenset(
    {"MISSING_CONTEXT", "MISSING_SOURCE", "PARTIAL", "INVALID", "UNREADABLE"}
)


class DecisionEvidenceError(ValueError):
    """Malformed evidence; the message is a fixed code and contains no input."""


def _require(condition, code):
    if not condition:
        raise DecisionEvidenceError(code)


def _snapshot(snapshot, as_of):
    if snapshot is None:
        return
    _require(type(snapshot) is Snapshot, "SNAPSHOT_TYPE")
    _require(
        type(snapshot.status) is str and snapshot.status in _SNAPSHOT_STATES, "SNAPSHOT_STATUS"
    )
    if snapshot.status in ("AVAILABLE", "FUTURE", "STALE"):
        _require(type(snapshot.date) is str and len(snapshot.date) == 10, "SNAPSHOT_DATE")
        try:
            day = date.fromisoformat(snapshot.date)
        except ValueError:
            raise DecisionEvidenceError("SNAPSHOT_DATE") from None
        _require(day.isoformat() == snapshot.date, "SNAPSHOT_DATE")
        _require((day > as_of) == (snapshot.status == "FUTURE"), "SNAPSHOT_DATE_STATUS")
        _require(
            type(snapshot.version) is str and _SNAPSHOT_VERSION.fullmatch(snapshot.version),
            "SNAPSHOT_VERSION",
        )
    else:
        _require(snapshot.date is None and snapshot.version is None, "SNAPSHOT_METADATA")


def _available(snapshot):
    return snapshot is not None and snapshot.status == "AVAILABLE"


def validate_report_context(report: EnrichedReport) -> None:
    """Validate the as-of date, snapshot metadata and each ordered context row."""
    _require(type(report.as_of) is date, "CONTEXT_AS_OF")
    _snapshot(report.kev, report.as_of)
    _snapshot(report.epss, report.as_of)
    _require(type(report.contexts) is tuple, "CONTEXTS_TYPE")
    _require(len(report.contexts) == len(report.scan_report.findings), "CONTEXTS_LENGTH")
    cve_evidence: dict[str, CveContext] = {}
    resolver_evidence = {}
    import_evidence = {}
    secret_evidence = {}
    workflow_evidence = {}
    for finding, context in zip(report.scan_report.findings, report.contexts, strict=True):
        _context(finding, context, report.kev, report.epss)
        if finding.category == Category.DEPENDENCY:
            resolver = _resolver_identity(finding)
            imported = _import_identity(finding)
            if resolver is not None:
                observation = (context.dependency_role, context.dependency_scope)
                _require(
                    resolver_evidence.setdefault(resolver, observation) == observation,
                    "RESOLVER_EVIDENCE_CONFLICT",
                )
            if imported is not None:
                observation = (context.source_import, context.source_import_files,
                               context.source_import_sites)
                _require(
                    import_evidence.setdefault(imported, observation) == observation,
                    "IMPORT_EVIDENCE_CONFLICT",
                )
        elif finding.file_path is not None:
            if finding.category == Category.SECRET:
                observation = context.secret_location
                _require(
                    secret_evidence.setdefault(finding.file_path, observation) == observation,
                    "SECRET_LOCATION_CONFLICT",
                )
            elif finding.category == Category.WORKFLOW:
                observation = context.workflow_privilege
                _require(
                    workflow_evidence.setdefault((finding.file_path, observation.job_start_line),
                                                 observation) == observation,
                    "WORKFLOW_EVIDENCE_CONFLICT",
                )
        # KEV and EPSS each refer to one report-wide snapshot. The same CVE
        # cannot change membership, score, percentile or availability merely
        # because a different dependency finding refers to it. Partial evidence
        # across *different* CVEs remains valid, and identical rows are reusable.
        for row in context.exploitation.cves:
            previous = cve_evidence.setdefault(row.cve, row)
            _require(previous == row, "CVE_EVIDENCE_CONFLICT")


def _evidence(field, applicable, predicate, known_reasons, unknown_reasons):
    _require(type(field) is Evidence and isinstance(field.state, EvidenceState), "EVIDENCE_TYPE")
    _require(type(field.reason) in (str, RoleReason, ScopeReason), "EVIDENCE_REASON")
    if not applicable:
        _require(
            field.state == EvidenceState.NOT_APPLICABLE
            and field.value is None
            and field.reason == "CATEGORY_NOT_APPLICABLE",
            "EVIDENCE_CATEGORY",
        )
    elif field.state == EvidenceState.KNOWN:
        _require(predicate(field.value), "EVIDENCE_VALUE")
        expected = known_reasons(field.value) if callable(known_reasons) else known_reasons
        _require(field.reason in expected, "EVIDENCE_REASON")
    else:
        _require(field.state == EvidenceState.UNKNOWN and field.value is None, "EVIDENCE_STATE")
        _require(field.reason in unknown_reasons, "EVIDENCE_REASON")


def _is_bool(value):
    return type(value) is bool


def _probability(value):
    return type(value) in (int, float) and 0 <= value <= 1 and isfinite(value)


def _risky_events(value):
    return (
        type(value) is tuple
        and all(type(event) is str and event in _RISKY_EVENTS for event in value)
        and tuple(sorted(set(value))) == value
    )


def _exploitation(finding, evidence, kev, epss):
    _require(type(evidence) is ExploitationEvidence, "EXPLOITATION_TYPE")
    _require(isinstance(evidence.epss_state, EvidenceState), "EPSS_STATE")
    _require(type(evidence.cves) is tuple, "CVE_ROWS_TYPE")
    applicable = finding.category == Category.DEPENDENCY
    _evidence(
        evidence.kev_listed,
        applicable,
        _is_bool,
        {"KEV_MEMBERSHIP"},
        {"MISSING_CONTEXT", "NO_KEV_EVIDENCE", "NO_CVE_ID"},
    )
    if not applicable:
        _require(
            not evidence.cves and evidence.epss_state == EvidenceState.NOT_APPLICABLE,
            "CVE_CATEGORY",
        )
        return
    wanted = sorted(
        {
            value.upper()
            for value in (*finding.vulnerability_ids, finding.rule_id)
            if _CVE.fullmatch(value.upper())
        }
    )
    rows = []
    for row in evidence.cves:
        _require(type(row) is CveContext and type(row.cve) is str, "CVE_ROW_TYPE")
        _require(_CVE.fullmatch(row.cve) is not None, "CVE_ID")
        rows.append(row.cve)
        _evidence(row.kev_listed, True, _is_bool, {"KEV_MEMBERSHIP"}, {"NO_KEV_EVIDENCE"})
        _evidence(row.epss_probability, True, _probability, {"EPSS_PROBABILITY"}, {"NO_EPSS_SCORE"})
        _evidence(row.epss_percentile, True, _probability, {"EPSS_PERCENTILE"}, {"NO_EPSS_SCORE"})
        if row.kev_listed.state == EvidenceState.KNOWN:
            _require(
                _available(kev) or (
                    kev is not None and kev.status == "STALE" and row.kev_listed.value is True
                ),
                "KEV_SNAPSHOT_EVIDENCE_MISMATCH",
            )
        _require(row.epss_probability.state == row.epss_percentile.state, "EPSS_PAIR_STATE")
        if row.epss_probability.state == EvidenceState.KNOWN:
            _require(_available(epss), "EPSS_SNAPSHOT_EVIDENCE_MISMATCH")
    # An explicitly absent exploitation observation may have no CVE rows and
    # unknown summaries. It cannot suppress known evidence from a supplied snapshot.
    missing = (
        not rows
        and evidence.kev_listed.reason == "MISSING_CONTEXT"
        and not _available(kev)
        and not (kev is not None and kev.status == "STALE")
        and not _available(epss)
    )
    _require(missing or rows == wanted, "CVE_ROWS_MISMATCH")
    flags = [row.kev_listed.value for row in evidence.cves]
    expected_kev = (
        True
        if any(flag is True for flag in flags)
        else (False if flags and all(flag is False for flag in flags) else None)
    )
    _require(evidence.kev_listed.value is expected_kev, "KEV_SUMMARY_MISMATCH")
    if expected_kev is None:
        allowed = {"NO_KEV_EVIDENCE"} if rows else {"NO_CVE_ID", "MISSING_CONTEXT"}
        _require(evidence.kev_listed.reason in allowed, "KEV_SUMMARY_REASON")
    expected_epss = (
        EvidenceState.KNOWN
        if any(row.epss_probability.state == EvidenceState.KNOWN for row in evidence.cves)
        else EvidenceState.UNKNOWN
    )
    _require(evidence.epss_state == expected_epss, "EPSS_SUMMARY_MISMATCH")


def _import_identity(finding):
    """Match the version-independent scope and package key of classify_imports."""
    ecosystem = finding.package_ecosystem
    name = finding.package_name
    pattern = {"npm": _NPM_NAME, "PyPI": _PYPI_NAME}.get(ecosystem)
    if pattern is None or finding.file_path is None or not _matches(name, pattern):
        return None
    return ecosystem, finding.file_path, _pypi_name(name) if ecosystem == "PyPI" else name


def _resolver_identity(finding):
    """Match the same-revision resolver's package/version and source lookup key."""
    identity = _import_identity(finding)
    if identity is None or not _matches(finding.package_version, _PACKAGE_VERSION):
        return None
    return *identity, finding.package_version


def _known_source(evidence):
    return evidence.state == EvidenceState.KNOWN


def _direct_workflow_path(path):
    # Keep aligned with classify_workflow_privilege's exact-source pairing.
    return (
        path is not None
        and path.startswith(".github/workflows/")
        and path.count("/") == 2
        and path.endswith((".yaml", ".yml"))
    )


def _validate_source_identity(finding, context):
    """Check necessary pairing constraints; not proof that the inputs were trusted."""
    if finding.category == Category.DEPENDENCY:
        for field in (context.dependency_role, context.dependency_scope):
            if _known_source(field):
                _require(_resolver_identity(finding) is not None, "RESOLVER_IDENTITY_MISSING")
                prefix = "NPM_" if finding.package_ecosystem == "npm" else "PIP_"
                _require(field.reason.startswith(prefix), "RESOLVER_ECOSYSTEM_MISMATCH")
        if _known_source(context.source_import):
            _require(_import_identity(finding) is not None, "IMPORT_IDENTITY_MISSING")
    elif finding.category == Category.SECRET and _known_source(context.secret_location):
        _require(finding.file_path is not None, "SECRET_LOCATION_MISSING")
    elif finding.category == Category.WORKFLOW:
        workflow = context.workflow_privilege
        if any(
            _known_source(field)
            for field in (
                workflow.write_permissions,
                workflow.risky_triggers,
                workflow.unpinned_actions,
            )
        ):
            _require(_direct_workflow_path(finding.file_path), "WORKFLOW_SOURCE_INVALID")


def _context(finding, context, kev, epss):
    _require(type(context) is FindingContext, "CONTEXT_TYPE")
    _require(
        type(context.finding_id) is str and context.finding_id == finding.finding_id, "CONTEXT_ID"
    )
    dependency = finding.category == Category.DEPENDENCY
    _evidence(
        context.dependency_role,
        dependency,
        lambda value: type(value) is str and value in _ROLE_KNOWN,
        lambda value: _ROLE_KNOWN[value],
        _RESOLVER_UNKNOWN | {"MISSING_CONTEXT"},
    )
    _evidence(
        context.dependency_scope,
        dependency,
        lambda value: type(value) is str and value in _SCOPE_KNOWN,
        lambda value: _SCOPE_KNOWN[value],
        _RESOLVER_UNKNOWN
        | {
            "MISSING_CONTEXT",
            ScopeReason.PIP_ENVIRONMENT_MISMATCH,
        },
    )
    _evidence(
        context.source_import,
        dependency,
        _is_bool,
        lambda value: {"STATIC_IMPORT_FOUND"} if value else {"NO_MATCH_IN_SUPPLIED_FILES"},
        {
            "MISSING_CONTEXT",
            "INCOMPLETE_SOURCE_SCOPE",
            "NO_SOURCE_SCOPE",
            "NO_IMPORT_MAPPING",
            "UNSUPPORTED_PACKAGE",
            "IMPORT_IDENTITY_UNVERIFIED",
            "IMPORT_VERSION_AMBIGUOUS",
            "IMPORT_MODULE_AMBIGUOUS",
            "IMPORT_LOCAL_SHADOW_POSSIBLE",
            "IMPORT_ATTRIBUTE_UNRESOLVED",
            "IMPORT_DYNAMIC_UNRESOLVED",
        },
    )
    _require(type(context.source_import_files) is tuple, "IMPORT_LOCATIONS_TYPE")
    _require(
        all(_safe_label(label) and len(label) <= 512 for label in context.source_import_files)
        and tuple(sorted(set(context.source_import_files))) == context.source_import_files,
        "IMPORT_LOCATIONS_INVALID",
    )
    if context.source_import_files:
        _require(dependency and context.source_import.value is True, "IMPORT_LOCATIONS_MISMATCH")
    sites = context.source_import_sites
    _require(type(sites) is tuple, "IMPORT_SITES_TYPE")
    _require(all(type(site) is tuple and len(site) == 2
                 and type(site[0]) is str and site[0] in context.source_import_files
                 and type(site[1]) is int and 1 <= site[1] <= 1024 * 1024
                 for site in sites), "IMPORT_SITES_INVALID")
    _require(tuple(sorted(set(sites))) == sites
             and len({site[0] for site in sites}) == len(sites), "IMPORT_SITES_ORDER")
    if sites:
        _require(dependency and finding.package_ecosystem == "PyPI"
                 and context.source_import.value is True, "IMPORT_SITES_MISMATCH")
    _exploitation(finding, context.exploitation, kev, epss)
    _evidence(
        context.secret_location,
        finding.category == Category.SECRET,
        lambda value: type(value) is str and value in ("APPLICATION", "FIXTURE"),
        lambda value: {"APPLICATION_PATH"} if value == "APPLICATION" else {"REVIEWED_FIXTURE_FILE"},
        {"MISSING_CONTEXT", "MISSING_LOCATION", "UNCLASSIFIED_PATH"},
    )
    workflow = context.workflow_privilege
    _require(type(workflow) is WorkflowEvidence, "WORKFLOW_EVIDENCE_TYPE")
    applicable = finding.category == Category.WORKFLOW
    if workflow.job_start_line is not None:
        _require(applicable and _direct_workflow_path(finding.file_path)
                 and type(workflow.job_start_line) is int
                 and finding.line_number is not None
                 and 1 <= workflow.job_start_line <= finding.line_number, "WORKFLOW_JOB_SCOPE")
    _evidence(
        workflow.write_permissions,
        applicable,
        _is_bool,
        {"DECLARED_WRITE_PERMISSIONS"},
        _WORKFLOW_UNKNOWN,
    )
    _evidence(
        workflow.risky_triggers,
        applicable,
        _risky_events,
        {"DECLARED_RISKY_TRIGGERS"},
        _WORKFLOW_UNKNOWN,
    )
    _evidence(
        workflow.unpinned_actions,
        applicable,
        _is_bool,
        {"DECLARED_ACTION_REFERENCES"},
        _WORKFLOW_UNKNOWN,
    )
    _validate_source_identity(finding, context)
