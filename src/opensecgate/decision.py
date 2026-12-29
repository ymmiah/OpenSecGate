"""Deterministic Stage 4 decisions over ordered, normalised scanner evidence.

Scoring is a documented research policy, not proof of exploitability. Fixed
safety decisions remain outside the configurable YAML. An invalid evaluation
never yields PASS; valid incomplete scans retain their per-finding decisions
but block the overall gate. No scanner, network call or evaluator is launched.
"""

from dataclasses import asdict, dataclass
from datetime import date
from decimal import Decimal
from enum import StrEnum
from pathlib import Path

from .context import Evidence, EvidenceState, FindingContext
from .decision_validation import DecisionEvidenceError, validate_report_context
from .enrichment import EnrichedReport
from .exploitation_context import Snapshot
from .integration import CombinedReport, ScanSummary, ScanValidationError, validate_scan
from .models import Category, Finding, ScanStatus, Severity
from .policy import Policy, PolicyValidationError, load_policy


class Decision(StrEnum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


_RANK = {Decision.PASS: 0, Decision.WARN: 1, Decision.BLOCK: 2}


@dataclass(frozen=True, slots=True)
class DecisionReason:
    """Stable reason code accompanied by a human-readable explanation."""

    code: str
    message: str


@dataclass(frozen=True, slots=True)
class Contribution:
    """One context signal's adjustment, even when it contributes zero."""

    signal: str
    points: int
    reason: str


@dataclass(frozen=True, slots=True)
class FindingDecision:
    """Decision for one position in the ordered scanner report; not a deduplication."""

    position: int
    finding_id: str
    category: Category
    severity: Severity
    base_score: int
    raw_score: int
    score: int
    decision: Decision
    contributions: tuple[Contribution, ...]
    reasons: tuple[DecisionReason, ...]
    unknown_evidence: tuple[str, ...]
    context: FindingContext

    def to_dict(self) -> dict:
        """Return JSON-compatible detached data with the original safe context."""
        return {
            "position": self.position,
            "finding_id": self.finding_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "base_score": self.base_score,
            "raw_score": self.raw_score,
            "score": self.score,
            "decision": self.decision.value,
            "contributions": [asdict(item) for item in self.contributions],
            "reasons": [asdict(item) for item in self.reasons],
            "unknown_evidence": list(self.unknown_evidence),
            "context": self.context.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class DecisionReport:
    """Aggregate decision and trusted traceability, with failures distinct from risks.

    `input_valid` means the evaluation completed on structurally valid evidence,
    even when a scanner returned a failure. `scan_is_clean` concerns only the
    scanner report; `is_clean` also requires a valid, successful gate evaluation.
    A PASS with findings is not a clean run.
    """

    decision: Decision
    findings: tuple[FindingDecision, ...]
    policy_digest: str | None
    scan_status: ScanStatus | None
    scan_is_clean: bool
    input_valid: bool
    reasons: tuple[DecisionReason, ...]
    scans: tuple[ScanSummary, ...] = ()
    conflicting_ids: tuple[str, ...] = ()
    as_of: date | None = None
    kev: Snapshot | None = None
    epss: Snapshot | None = None

    @property
    def is_clean(self) -> bool:
        return self.input_valid and self.scan_is_clean and self.decision == Decision.PASS

    def to_dict(self) -> dict:
        """Serialize in deterministic finding, scan and contribution order."""
        return {
            "schema_version": 1,
            "decision": self.decision.value,
            "findings": [item.to_dict() for item in self.findings],
            "policy_digest": self.policy_digest,
            "scan_status": self.scan_status.value if self.scan_status is not None else None,
            "scan_is_clean": self.scan_is_clean,
            "is_clean": self.is_clean,
            "input_valid": self.input_valid,
            "reasons": [asdict(item) for item in self.reasons],
            "scans": [scan.to_dict() for scan in self.scans],
            "conflicting_ids": list(self.conflicting_ids),
            "as_of": self.as_of.isoformat() if self.as_of is not None else None,
            "snapshots": {
                "kev": asdict(self.kev) if self.kev is not None else None,
                "epss": asdict(self.epss) if self.epss is not None else None,
            },
        }


def _threshold(score, policy):
    if score >= policy.thresholds["block"]:
        return Decision.BLOCK
    if score >= policy.thresholds["warn"]:
        return Decision.WARN
    return Decision.PASS


def _is_known(evidence: Evidence):
    return evidence.state == EvidenceState.KNOWN


def _evaluate_finding(position: int, finding: Finding, context: FindingContext, policy: Policy):
    contributions = []
    reasons = []
    unknown = []
    overrides = []
    weights = policy.context_weights

    def add(signal, points, description):
        contributions.append(Contribution(signal, points, description))

    def observe(signal, evidence, amount, positive_reason, neutral_reason):
        if not _is_known(evidence):
            unknown.append(signal)
            add(signal, 0, "Applicable evidence is unknown; no adjustment.")
        elif evidence.value:
            add(signal, amount, positive_reason)
        else:
            add(signal, 0, neutral_reason)

    base = policy.severity[finding.severity.value]
    if finding.category == Category.DEPENDENCY:
        role = context.dependency_role
        scope = context.dependency_scope
        if not _is_known(role):
            unknown.append("dependency_role")
            add("dependency_role", 0, "Dependency relationship is unknown; no adjustment.")
        elif role.value == "DIRECT":
            add("dependency_role", weights["dependency_direct"], "Direct dependency observed.")
        else:
            add("dependency_role", 0, "Transitive dependency is not assumed to be safer.")
        if not _is_known(scope):
            unknown.append("dependency_scope")
            add("dependency_scope", 0, "Dependency scope is unknown; no discount.")
        elif scope.value == "PRODUCTION":
            add(
                "dependency_scope",
                weights["dependency_production"],
                "Production occurrence observed.",
            )
        else:
            add(
                "dependency_scope",
                weights["dependency_development"],
                "Development-only resolver evidence; policy discount, not proof of safety.",
            )
        observe(
            "source_import",
            context.source_import,
            weights["source_imported"],
            "Static import observed; this does not prove reachability.",
            "No static import in supplied files; no discount.",
        )
        exploitation = context.exploitation
        if exploitation.kev_listed.value is True or any(
            row.kev_listed.value is True for row in exploitation.cves
        ):
            overrides.append(
                DecisionReason(
                    "KEV_BLOCK", "Known exploitation in the KEV catalogue requires BLOCK."
                )
            )
        if not _is_known(exploitation.kev_listed) or any(
            not _is_known(row.kev_listed) for row in exploitation.cves
        ):
            unknown.append("kev_listed")
        add("kev_listed", 0, "KEV is a fixed safety rule, not a weighted adjustment.")
        known_scores = [
            row.epss_probability.value
            for row in exploitation.cves
            if _is_known(row.epss_probability)
        ]
        if not known_scores or any(
            not _is_known(row.epss_probability) for row in exploitation.cves
        ):
            unknown.append("epss_probability")
        points = 0
        if known_scores:
            # Exact rational arithmetic also avoids dependence on Decimal's ambient
            # thread-local rounding context. All validated scores are nonnegative.
            numerator, denominator = Decimal(str(max(known_scores))).as_integer_ratio()
            points = numerator * weights["epss_max"] // denominator
        add(
            "epss_probability",
            points,
            "Maximum known CVE probability used once; fractional points are truncated."
            if known_scores
            else "EPSS probability is unknown; no adjustment.",
        )
    elif finding.category == Category.SECRET:
        location = context.secret_location
        if not _is_known(location):
            unknown.append("secret_location")
            add("secret_location", 0, "Secret location is unknown; no exemption.")
        elif location.value == "APPLICATION":
            add("secret_location", 0, "Application location is the live-secret proxy.")
            overrides.append(
                DecisionReason(
                    "LIVE_SECRET_BLOCK", "A reported secret in application code requires BLOCK."
                )
            )
        else:
            add(
                "secret_location",
                0,
                "Reviewed fixture location alone does not prove a secret is inert.",
            )
        # A secret finding is never cleared just because the location is a fixture.
        if location.value != "APPLICATION":
            reasons.append(
                DecisionReason(
                    "SECRET_REVIEW",
                    "Secret findings outside known application locations need at least WARN.",
                )
            )
    elif finding.category == Category.WORKFLOW:
        workflow = context.workflow_privilege
        observe(
            "workflow_write_permissions",
            workflow.write_permissions,
            weights["workflow_write_permissions"],
            "Write permissions observed in supplied workflow.",
            "No write permissions in supplied declarations; no discount.",
        )
        observe(
            "workflow_risky_triggers",
            workflow.risky_triggers,
            weights["workflow_risky_triggers"],
            "One or more selected risky triggers observed.",
            "No selected risky triggers observed; no discount.",
        )
        observe(
            "workflow_unpinned_actions",
            workflow.unpinned_actions,
            weights["workflow_unpinned_actions"],
            "Unpinned action reference observed.",
            "No unpinned references observed; no discount.",
        )

    raw = base + sum(item.points for item in contributions)
    score = max(0, min(100, raw))
    decision = _threshold(score, policy)
    reasons.insert(
        0,
        DecisionReason(
            "WEIGHTED_SCORE",
            f"Score {score} from severity base {base} and context adjustments gives {decision.value}.",
        ),
    )
    if raw != score:
        reasons.append(
            DecisionReason("SCORE_CLAMPED", f"Raw score {raw} was limited to the 0–100 scale.")
        )
    if finding.severity == Severity.UNKNOWN:
        reasons.append(
            DecisionReason("UNKNOWN_SEVERITY", "Unknown scanner severity requires at least WARN.")
        )
        decision = max(decision, Decision.WARN, key=_RANK.__getitem__)
    if unknown:
        reasons.append(
            DecisionReason(
                "UNKNOWN_CONTEXT", "Applicable context is incomplete; at least WARN is required."
            )
        )
        decision = max(decision, Decision.WARN, key=_RANK.__getitem__)
    if finding.category == Category.SECRET and context.secret_location.value != "APPLICATION":
        decision = max(decision, Decision.WARN, key=_RANK.__getitem__)
    if overrides:
        reasons.extend(overrides)
        decision = Decision.BLOCK
    return FindingDecision(
        position,
        finding.finding_id,
        finding.category,
        finding.severity,
        base,
        raw,
        score,
        decision,
        tuple(contributions),
        tuple(reasons),
        tuple(unknown),
        context,
    )


def _failure(code, message, *, scan: CombinedReport | None = None, policy: Policy | None = None):
    # Only previously validated scan/policy data may appear on the failure path.
    return DecisionReport(
        decision=Decision.BLOCK,
        findings=(),
        policy_digest=policy.digest if policy is not None else None,
        scan_status=scan.status if scan is not None else None,
        scan_is_clean=scan.is_clean if scan is not None else False,
        input_valid=False,
        reasons=(DecisionReason(code, message),),
        scans=scan.scans if scan is not None else (),
        conflicting_ids=scan.conflicting_ids if scan is not None else (),
    )


def _validated_policy(policy):
    if type(policy) is not Policy:
        raise PolicyValidationError("Invalid policy instance")
    # Recreate from semantic fields and verify the digest before applying weights.
    validated = Policy(**policy.to_dict())
    if validated.digest != policy.digest:
        raise PolicyValidationError("Invalid policy digest")
    return validated


def evaluate_report(report: EnrichedReport, policy: Policy) -> DecisionReport:
    """Evaluate the full ordered report; BLOCK on invalid inputs or evaluation failure.

    The same validated inputs always produce the same serialized result. Unknown
    applicable context floors a finding at WARN; an invalid context record or
    incomplete scanner execution always blocks the gate. Positive KEV and the
    application-location secret proxy override weighted scores independently.
    """
    scan = validated_policy = None
    try:
        validated_policy = _validated_policy(policy)
    except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
        # Do not echo a path, invalid YAML, or arbitrary external exception text.
        # Read the scan separately so a previously validated result can be shown.
        if type(report) is EnrichedReport:
            try:
                validate_scan(report.scan_report)
                scan = report.scan_report
            except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
                scan = None
        return _failure(
            "POLICY_INVALID", "The policy could not be validated; the gate is blocked.", scan=scan
        )
    try:
        if type(report) is not EnrichedReport:
            raise ScanValidationError("ENRICHED_REPORT_TYPE")
        validate_scan(report.scan_report)
        scan = report.scan_report
    except ScanValidationError as exc:
        return _failure(
            "SCAN_INVALID",
            f"Invalid scanner evidence ({exc}); the gate is blocked.",
            policy=validated_policy,
        )
    except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
        return _failure(
            "SCAN_INVALID",
            "Scanner evidence could not be validated; the gate is blocked.",
            policy=validated_policy,
        )
    try:
        validate_report_context(report)
    except DecisionEvidenceError as exc:
        return _failure(
            "CONTEXT_INVALID",
            f"Invalid context evidence ({exc}); the gate is blocked.",
            scan=scan,
            policy=validated_policy,
        )
    except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
        return _failure(
            "CONTEXT_INVALID",
            "Context evidence could not be validated; the gate is blocked.",
            scan=scan,
            policy=validated_policy,
        )
    try:
        findings = tuple(
            _evaluate_finding(position, finding, context, validated_policy)
            for position, (finding, context) in enumerate(
                zip(scan.findings, report.contexts, strict=True)
            )
        )
        decision = max(
            (item.decision for item in findings), default=Decision.PASS, key=_RANK.__getitem__
        )
        reasons = []
        if scan.status != ScanStatus.SUCCESS:
            decision = Decision.BLOCK
            reasons.append(
                DecisionReason(
                    "SCAN_INCOMPLETE",
                    "Scanner evidence is incomplete, failed or conflicting; the gate is blocked.",
                )
            )
        if findings:
            worst = max((item.decision for item in findings), key=_RANK.__getitem__)
            reasons.append(
                DecisionReason(
                    f"FINDING_{worst.value}", f"Highest finding decision is {worst.value}."
                )
            )
        elif scan.is_clean:
            reasons.append(
                DecisionReason("SCAN_CLEAN", "All four scanner sources succeeded with no findings.")
            )
        return DecisionReport(
            decision,
            findings,
            validated_policy.digest,
            scan.status,
            scan.is_clean,
            True,
            tuple(reasons),
            scan.scans,
            scan.conflicting_ids,
            report.as_of,
            report.kev,
            report.epss,
        )
    except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
        return _failure(
            "EVALUATION_FAILED",
            "The decision calculation failed; the gate is blocked.",
            scan=scan,
            policy=validated_policy,
        )


def evaluate_policy_file(report: EnrichedReport, path: str | Path) -> DecisionReport:
    """Load a local policy file then evaluate, returning BLOCK on a load failure."""
    try:
        policy = load_policy(path)
    except Exception:  # noqa: BLE001 - the gate must fail closed, without exposing inputs.
        policy = None
    return evaluate_report(report, policy)
