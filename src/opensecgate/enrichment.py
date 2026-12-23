"""Attach six context signals to the ordered findings of a combined scanner report."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

from .context import FindingContext, build_finding_context
from .dependency_context import PipScopeReports, classify_dependencies, classify_dependency_scopes
from .exploitation_context import Snapshot, enrich_exploitation
from .import_context import classify_imports
from .integration import CombinedReport
from .models import Category
from .secret_context import SecretLocationRules, classify_secret_locations
from .workflow_context import classify_workflow_privilege


@dataclass(frozen=True, slots=True, kw_only=True)
class ContextInputs:
    """Trusted local inputs, paired with source labels from the same revision."""

    as_of: date
    npm_lockfiles: Mapping[str, str | Path] = field(default_factory=dict)
    pip_role_reports: Mapping[str, str | Path] = field(default_factory=dict)
    pip_scope_reports: Mapping[str, PipScopeReports] = field(default_factory=dict)
    source_groups: Mapping[tuple[str, str], Mapping[str, str | Path]] = field(default_factory=dict)
    pypi_modules: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    node_executable: str | Path = "node"
    kev_json: str | Path | None = None
    epss_csv: str | Path | None = None
    secret_rules: SecretLocationRules = field(default_factory=SecretLocationRules)
    workflow_files: Mapping[str, str | Path] = field(default_factory=dict)

    def __post_init__(self):
        if type(self.as_of) is not date:
            raise TypeError("Expected an as-of date")


@dataclass(frozen=True, slots=True)
class EnrichedReport:
    scan_report: CombinedReport
    contexts: tuple[FindingContext, ...]
    as_of: date
    kev: Snapshot | None
    epss: Snapshot | None

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "scan_report": self.scan_report.to_dict(),
            "as_of": self.as_of.isoformat(),
            "snapshots": {
                "kev": asdict(self.kev) if self.kev is not None else None,
                "epss": asdict(self.epss) if self.epss is not None else None,
            },
            "contexts": [context.to_dict() for context in self.contexts],
        }


def enrich_report(report: CombinedReport, *, inputs: ContextInputs) -> EnrichedReport:
    """Preserve the original scan result and one context per finding position."""
    findings = report.findings
    contexts = [build_finding_context(finding) for finding in findings]
    dependencies = [
        index for index, finding in enumerate(findings) if finding.category == Category.DEPENDENCY
    ]
    kev = epss = None
    if dependencies:
        items = [findings[index] for index in dependencies]
        roles = classify_dependencies(
            items, npm_lockfiles=inputs.npm_lockfiles, pip_reports=inputs.pip_role_reports
        )
        scopes = classify_dependency_scopes(
            items, npm_lockfiles=inputs.npm_lockfiles, pip_reports=inputs.pip_scope_reports
        )
        imports = classify_imports(
            items,
            source_groups=inputs.source_groups,
            pypi_modules=inputs.pypi_modules,
            node_executable=inputs.node_executable,
        )
        threat = enrich_exploitation(
            items, as_of=inputs.as_of, kev_json=inputs.kev_json, epss_csv=inputs.epss_csv
        )
        kev, epss = threat.kev, threat.epss
        for index, role, scope, source_import, exploitation in zip(
            dependencies, roles, scopes, imports, threat.findings, strict=True
        ):
            contexts[index] = build_finding_context(
                findings[index],
                dependency_role=role,
                dependency_scope=scope,
                source_import=source_import,
                exploitation=exploitation,
            )

    secrets = [
        index for index, finding in enumerate(findings) if finding.category == Category.SECRET
    ]
    locations = classify_secret_locations(
        (findings[index] for index in secrets), rules=inputs.secret_rules
    )
    for index, location in zip(secrets, locations, strict=True):
        contexts[index] = build_finding_context(findings[index], secret_location=location)

    workflows = [
        index for index, finding in enumerate(findings) if finding.category == Category.WORKFLOW
    ]
    privileges = classify_workflow_privilege(
        (findings[index] for index in workflows), workflow_files=inputs.workflow_files
    )
    for index, privilege in zip(workflows, privileges, strict=True):
        contexts[index] = build_finding_context(findings[index], workflow_privilege=privilege)

    return EnrichedReport(report, tuple(contexts), inputs.as_of, kev, epss)
