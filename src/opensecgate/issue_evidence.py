"""Core interpretation of normalised scanner evidence, never a vulnerability verifier.

Only reviewed rule identities have specialised guidance. No source snippets,
scanner messages, credentials, guessed advisory versions or live exploit claims.
"""

from dataclasses import asdict, dataclass
from enum import StrEnum

from .advisory_evidence import AdvisoryFact, validate_advisory
from .dependency_path import DependencyPath, validate_dependency_path
from .models import Category, Finding, Scanner
from .secret_source_evidence import SecretSourceFact, validate_secret_source
from .source_context import SourceContext, validate_source_context
from .workflow_location import WorkflowLocation, validate_workflow_location


class LocationPrecision(StrEnum):
    RANGE = "LINE_RANGE"
    LINE = "LINE"
    FILE = "FILE_ONLY"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class IssueEvidence:
    finding_id: str
    location_precision: LocationPrecision
    mechanism: str
    possible_impact: str
    review: str
    retest: str
    interpretation: str
    verification: str = "SCANNER_REPORTED_NOT_INDEPENDENTLY_VERIFIED"

    def to_dict(self):
        return asdict(self)


# Exact identities, not substring guesses. Guidance describes the reported
# rule's mechanism, not a verified exploit or the target's actual permissions.
# Reference: https://docs.zizmor.sh/audits/ (zizmor 1.33.1 supported by runner).
_WORKFLOW_RULES = {
    "excessive-permissions": (
        "Workflow or job token permissions may be broader than necessary.",
        "A compromised step could exercise unnecessary repository permissions.",
        "Inspect the reported job and inherited permissions. Declare only the scopes needed.",
        "Rescan and verify the workflow still completes with least privilege.",
    ),
    "unpinned-uses": (
        "An action reference is not pinned to an immutable commit.",
        "A mutable action reference can resolve to changed upstream code.",
        "Review the exact uses reference. Pin a trusted, reviewed full commit SHA.",
        "Rescan and run the workflow in a controlled test environment.",
    ),
    "artipacked": (
        "Checkout credentials may persist in files that later become artifacts.",
        "A subsequent step or artifact could expose repository credentials.",
        ("Inspect checkout credential persistence and artifact paths; disable persistence "
         "where not needed and exclude credentials from artifacts."),
        "Rescan and inspect a controlled artifact for absence of credential material.",
    ),
}


def assess_issue(finding: Finding) -> IssueEvidence:
    """Interpret one validated finding without changing its identity or gate score."""
    if finding.file_path is None:
        precision = LocationPrecision.UNKNOWN
    elif finding.line_number is None:
        precision = LocationPrecision.FILE
    elif finding.metadata.get("end_line") is not None:
        precision = LocationPrecision.RANGE
    else:
        precision = LocationPrecision.LINE

    interpretation = "CATEGORY_GUIDANCE_ONLY"
    if finding.scanner == Scanner.ZIZMOR and finding.rule_id in _WORKFLOW_RULES:
        mechanism, impact, review, retest = _WORKFLOW_RULES[finding.rule_id]
        interpretation = "DOCUMENTED_RULE"
    elif finding.category == Category.DEPENDENCY:
        mechanism = "The scanner associated the reported package version with an advisory."
        impact = "The reported version may contain a vulnerability; reachability is not proven."
        review = ("Check the exact advisory and package entry for affected and fixed versions. "
                  "Review the dependency relationship before selecting an update.")
        retest = "Rescan the updated lockfile and run dependency/application regression tests."
        interpretation = "ADVISORY_MATCH"
    elif finding.category == Category.SECRET:
        mechanism = "A secret-detection rule matched the reported location."
        impact = "A real, active credential could permit unauthorised access."
        review = ("Inspect the location locally without copying the value. If genuine, "
                  "revoke or rotate it and move the credential to approved secret storage.")
        retest = "Rescan the location; verify any genuine credential was revoked or rotated."
        interpretation = "SECRET_RULE_MATCH"
    else:
        mechanism = "The exact scanner rule reported a match; its mechanism is not verified here."
        impact = "Unknown until the rule and source are reviewed."
        review = ("Read the exact rule definition and inspect the reported source locally. "
                  "Do not infer a root cause or apply an automated fix from the rule name.")
        retest = "Rerun the same rule and relevant regression tests after a reviewed correction."
        interpretation = "RULE_REVIEW_REQUIRED"
    return IssueEvidence(finding.finding_id, precision, mechanism, impact, review, retest,
                         interpretation)


class AnchorState(StrEnum):
    UNKNOWN = "UNKNOWN"
    FILE = "SNAPSHOT_FILE_PRESENT"
    LINE = "SNAPSHOT_LINE_BOUNDS_VERIFIED"
    PIN = "EXACT_REQUIREMENTS_PIN_VERIFIED"
    PACKAGE = "LOCKFILE_PACKAGE_VERIFIED"
    MUTABLE_REF = "MUTABLE_ACTION_REFERENCE_OBSERVED"


@dataclass(frozen=True, slots=True)
class NativeAnchor:
    """Source observation from the bounded, unchanged native scan snapshot."""

    finding_id: str
    state: AnchorState
    line_number: int | None = None
    advisory: AdvisoryFact | None = None
    dependency_path: DependencyPath | None = None
    source_context: SourceContext | None = None
    workflow_location: WorkflowLocation | None = None
    secret_source: SecretSourceFact | None = None

    def to_dict(self):
        return asdict(self)


def validate_anchor(anchor: NativeAnchor, finding: Finding):
    """Reject impossible associations; only the native runner produces observations."""
    if type(anchor) is not NativeAnchor or anchor.finding_id != finding.finding_id:
        raise ValueError("Unpaired native source anchor")
    if not isinstance(anchor.state, AnchorState):
        raise TypeError("Invalid native source anchor")
    if anchor.line_number is not None and (
        type(anchor.line_number) is not int or anchor.line_number < 1
    ):
        raise ValueError("Invalid native source anchor")
    if anchor.state == AnchorState.UNKNOWN:
        valid = finding.file_path is None and anchor.line_number is None
    elif anchor.state == AnchorState.FILE:
        valid = finding.file_path is not None and anchor.line_number is None
    elif anchor.state == AnchorState.PIN:
        valid = (finding.scanner == Scanner.OSV and finding.package_ecosystem == "PyPI"
                 and finding.file_path is not None
                 and finding.file_path.split("/")[-1] == "requirements.txt"
                 and finding.line_number is None and anchor.line_number is not None)
    elif anchor.state == AnchorState.PACKAGE:
        valid = (finding.scanner == Scanner.OSV and finding.file_path is not None
                 and finding.package_name is not None and anchor.line_number is None)
    else:
        valid = (finding.file_path is not None and finding.line_number is not None
                 and anchor.line_number == finding.line_number)
        if anchor.state == AnchorState.MUTABLE_REF:
            valid &= finding.scanner == Scanner.ZIZMOR and finding.rule_id == "unpinned-uses"
    if not valid:
        raise ValueError("Inconsistent native source anchor")
    if anchor.advisory is not None:
        validate_advisory(anchor.advisory, finding)
    if anchor.dependency_path is not None:
        if anchor.state not in {AnchorState.PIN, AnchorState.PACKAGE}:
            raise ValueError("Dependency path requires an exact package anchor")
        validate_dependency_path(anchor.dependency_path, finding)
    if anchor.source_context is not None:
        validate_source_context(anchor.source_context, finding)
    if anchor.workflow_location is not None:
        validate_workflow_location(anchor.workflow_location, finding)
    if anchor.secret_source is not None:
        validate_secret_source(anchor.secret_source, finding)
