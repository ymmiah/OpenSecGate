"""Deterministic, local renderers for evaluated evidence (never raw scanner output).

Supply the validated CombinedReport to retain source locations and full context.
Without it, reports explicitly omit unpaired source details and context records.
No renderer accesses the filesystem, fetches documentation or executes a scanner.
"""

import json
import re
from collections import Counter
from dataclasses import asdict
from datetime import date
from html import escape
from unicodedata import category as unicode_category
from urllib.parse import quote

from .advisory_evidence import _version
from .context import EvidenceState
from .context_metrics import context_coverage, dimensions
from .decision import Contribution, Decision, DecisionReason, DecisionReport, FindingDecision
from .decision_validation import validate_report_context
from .enrichment import EnrichedReport
from .exploitation_context import Snapshot
from .integration import CombinedReport, ScanSummary, validate_scan
from .issue_evidence import AnchorState, assess_issue, validate_anchor
from .models import Category, Diagnostic, Scanner, ScanStatus, Severity
from .secret_source_evidence import SecretSourceState
from .source_context import describe_source_context

_ID = re.compile(r"v1:[0-9a-f]{64}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}", re.ASCII)
_SOURCE_ID = re.compile(r"[A-Za-z0-9_.-]{1,512}", re.ASCII)
_PACKAGE = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*", re.ASCII)
_PACKAGE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}", re.ASCII)
_SNAPSHOT_VERSION = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
_RANK = {Decision.PASS: 0, Decision.WARN: 1, Decision.BLOCK: 2}

# Render fixed explanations rather than copying a caller's arbitrary message.
_REASONS = {
    "KEV_BLOCK": "Known exploitation in the KEV catalogue requires BLOCK.",
    "LIVE_SECRET_BLOCK": "A secret reported in an application path requires BLOCK.",
    "SECRET_REVIEW": "A reported secret needs review even outside known application paths.",
    "UNKNOWN_SEVERITY": "Unknown scanner severity requires at least WARN.",
    "UNKNOWN_CONTEXT": "Applicable context is incomplete; at least WARN is required.",
    "POLICY_INVALID": "The policy could not be validated; the gate is blocked.",
    "SCAN_INVALID": "Scanner evidence could not be validated; the gate is blocked.",
    "CONTEXT_INVALID": "Context evidence could not be validated; the gate is blocked.",
    "EVALUATION_FAILED": "The decision calculation failed; the gate is blocked.",
    "SCAN_INCOMPLETE": "Scanner evidence is incomplete, failed or conflicting; the gate is blocked.",
    "SCAN_CLEAN": "All four scanner sources reported successful runs with no findings.",
    "FINDING_PASS": "Highest finding decision is PASS.",
    "FINDING_WARN": "Highest finding decision is WARN.",
    "FINDING_BLOCK": "Highest finding decision is BLOCK.",
    "INPUT_INVALID": "Input evidence could not be validated; the gate is blocked.",
    "SCAN_EXECUTION_FAILED": "Scanner execution failed; the gate is blocked.",
    "OUTPUT_FAILED": "The report output could not be written; the gate is blocked.",
}
_SIGNAL_LABELS = {
    "dependency_role": "Dependency relationship",
    "dependency_scope": "Dependency environment",
    "source_import": "Static import",
    "kev_listed": "Known exploitation (KEV)",
    "epss_probability": "EPSS probability",
    "secret_location": "Secret location",
    "workflow_write_permissions": "Workflow write permissions",
    "workflow_risky_triggers": "Risky workflow triggers",
    "workflow_unpinned_actions": "Unpinned action references",
}
# These strings are constant in the decision engine. Reject unexpected content
# rather than allowing arbitrary prose to become a report output channel.
_CONTRIBUTION_REASONS = frozenset(
    {
        "Applicable evidence is unknown; no adjustment.",
        "Dependency relationship is unknown; no adjustment.",
        "Direct dependency observed.",
        "Transitive dependency is not assumed to be safer.",
        "Dependency scope is unknown; no discount.",
        "Production occurrence observed.",
        "Development-only resolver evidence; policy discount, not proof of safety.",
        "Static import observed; this does not prove reachability.",
        "No static import in supplied files; no discount.",
        "KEV is a fixed safety rule, not a weighted adjustment.",
        "Maximum known CVE probability used once; fractional points are truncated.",
        "EPSS probability is unknown; no adjustment.",
        "Secret location is unknown; no exemption.",
        "Application location is the live-secret proxy.",
        "Reviewed fixture location alone does not prove a secret is inert.",
        "Write permissions observed in supplied workflow.",
        "No write permissions in supplied declarations; no discount.",
        "One or more selected risky triggers observed.",
        "No selected risky triggers observed; no discount.",
        "Unpinned action reference observed.",
        "No unpinned references observed; no discount.",
    }
)
_CATEGORY_TEXT = {
    Category.CODE: "Code finding. Review the rule and reported source location.",
    Category.DEPENDENCY: "Dependency finding. Review the advisory and affected package.",
    Category.SECRET: "Potential secret detected; the credential itself is not retained.",
    Category.WORKFLOW: "Workflow finding. Review the rule and reported workflow location.",
}


class ReportValidationError(ValueError):
    """Invalid or unpaired report evidence; never echoes caller-controlled values."""


def _require(condition):
    if not condition:
        raise ReportValidationError("Report evidence is invalid or inconsistent.")


def _matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _valid_int(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _reason(reason, row=None):
    _require(type(reason) is DecisionReason and type(reason.code) is str)
    if reason.code == "WEIGHTED_SCORE" and row is not None:
        text = (
            f"Weighted score {row.score} from base {row.base_score} and context adjustments. "
            "Fixed safety and uncertainty rules can override the weighted result."
        )
    elif reason.code == "SCORE_CLAMPED" and row is not None:
        text = f"Raw score {row.raw_score} was limited to the 0â€“100 scale."
    else:
        _require(reason.code in _REASONS)
        text = _REASONS[reason.code]
    return {"code": reason.code, "message": text}


def _snapshot(value, as_of):
    if value is None:
        return None
    _require(type(value) is Snapshot and type(value.status) is str)
    if value.status in ("AVAILABLE", "FUTURE", "STALE"):
        _require(type(as_of) is date and type(value.date) is str)
        day = date.fromisoformat(value.date)
        _require(day.isoformat() == value.date and (day > as_of) == (value.status == "FUTURE"))
        _require(_matches(value.version, _SNAPSHOT_VERSION))
    else:
        _require(
            value.status in ("MISSING", "UNREADABLE", "INVALID")
            and value.date is None
            and value.version is None
        )
    return asdict(value)


def _scan_summary(summary, row_count):
    _require(type(summary) is ScanSummary and isinstance(summary.scanner, Scanner))
    _require(isinstance(summary.status, ScanStatus))
    _require(summary.diagnostic is None or isinstance(summary.diagnostic, Diagnostic))
    _require(type(summary.finding_indexes) is tuple)
    _require(
        all(
            type(index) is int and index >= 0 and (row_count is None or index < row_count)
            for index in summary.finding_indexes
        )
    )
    if summary.diagnostic == Diagnostic.SCANNER_UNAVAILABLE:
        _require(
            summary.version is None
            and summary.exit_code is None
            and summary.status == ScanStatus.FAILED
            and not summary.finding_indexes
        )
    else:
        _require(_matches(summary.version, _VERSION) and type(summary.exit_code) is int)
    if summary.status == ScanStatus.SUCCESS:
        _require(summary.diagnostic is None)
    else:
        _require(
            summary.diagnostic is not None
            and bool(summary.finding_indexes) == (summary.status == ScanStatus.PARTIAL)
        )
    return summary.to_dict()


def _source(finding):
    # Finding identity and relative source paths have already passed validate_scan;
    # further constrain the scanner/identifier fields to supported adapter grammar.
    _require(_matches(finding.rule_id, _SOURCE_ID))
    _require(all(_matches(item, _SOURCE_ID) for item in finding.vulnerability_ids))
    if finding.package_name is not None:
        _require(
            finding.package_ecosystem in ("npm", "PyPI")
            and _matches(finding.package_name, _PACKAGE)
            and len(finding.package_name) <= 256
        )
        _require(
            finding.package_version is None or _matches(finding.package_version, _PACKAGE_VERSION)
        )
    return {
        "scanner": finding.scanner.value,
        "rule_id": finding.rule_id,
        "message": _CATEGORY_TEXT[finding.category],
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "column_number": finding.column_number,
        "package_ecosystem": finding.package_ecosystem,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "occurrence_index": finding.occurrence_index,
        "vulnerability_ids": list(finding.vulnerability_ids),
        "metadata": dict(finding.metadata),
    }


def _known(evidence):
    return evidence.state == EvidenceState.KNOWN


def _fixed_decision_requirements(row, reasons, *, paired):
    """Reject contradictions to policy-independent engine guarantees."""
    codes = [reason["code"] for reason in reasons]
    _require(len(set(codes)) == len(codes) and codes[0] == "WEIGHTED_SCORE")
    _require(("UNKNOWN_SEVERITY" in codes) == (row.severity == Severity.UNKNOWN))
    _require(("UNKNOWN_CONTEXT" in codes) == bool(row.unknown_evidence))
    _require(("SCORE_CLAMPED" in codes) == (row.score != row.raw_score))
    if row.severity == Severity.UNKNOWN or row.unknown_evidence or row.category == Category.SECRET:
        _require(row.decision != Decision.PASS)
    if "KEV_BLOCK" in codes or "LIVE_SECRET_BLOCK" in codes:
        _require(row.decision == Decision.BLOCK)
    _require("KEV_BLOCK" not in codes or row.category == Category.DEPENDENCY)
    _require("LIVE_SECRET_BLOCK" not in codes or row.category == Category.SECRET)
    _require(
        ("SECRET_REVIEW" in codes)
        == (row.category == Category.SECRET and "LIVE_SECRET_BLOCK" not in codes)
    )
    if not paired:
        return

    # validate_report_context has already established the source/context pairing.
    # Check the non-configurable safety overrides and known/unknown states;
    # weighted-policy arithmetic still belongs to the existing decision engine.
    ctx = row.context
    missing = []
    if row.category == Category.DEPENDENCY:
        missing.extend(
            name
            for name, evidence in (
                ("dependency_role", ctx.dependency_role),
                ("dependency_scope", ctx.dependency_scope),
                ("source_import", ctx.source_import),
            )
            if not _known(evidence)
        )
        exploitation = ctx.exploitation
        kev = exploitation.kev_listed.value is True or any(
            candidate.kev_listed.value is True for candidate in exploitation.cves
        )
        _require(("KEV_BLOCK" in codes) == kev)
        if not _known(exploitation.kev_listed) or any(
            not _known(candidate.kev_listed) for candidate in exploitation.cves
        ):
            missing.append("kev_listed")
        if not exploitation.cves or any(
            not _known(candidate.epss_probability) for candidate in exploitation.cves
        ):
            missing.append("epss_probability")
    elif row.category == Category.SECRET:
        _require(("LIVE_SECRET_BLOCK" in codes) == (ctx.secret_location.value == "APPLICATION"))
        if not _known(ctx.secret_location):
            missing.append("secret_location")
    elif row.category == Category.WORKFLOW:
        privilege = ctx.workflow_privilege
        missing.extend(
            name
            for name, evidence in (
                ("workflow_write_permissions", privilege.write_permissions),
                ("workflow_risky_triggers", privilege.risky_triggers),
                ("workflow_unpinned_actions", privilege.unpinned_actions),
            )
            if not _known(evidence)
        )
    _require(tuple(missing) == row.unknown_evidence)


def _finding(row, position, source=None, anchor=None):
    _require(
        type(row) is FindingDecision and type(row.position) is int and row.position == position
    )
    _require(
        _matches(row.finding_id, _ID)
        and isinstance(row.category, Category)
        and isinstance(row.severity, Severity)
        and isinstance(row.decision, Decision)
    )
    _require(
        _valid_int(row.base_score, 0, 100)
        and type(row.raw_score) is int
        and _valid_int(row.score, 0, 100)
    )
    _require(row.score == max(0, min(100, row.raw_score)))
    _require(type(row.contributions) is tuple and type(row.reasons) is tuple and row.reasons)
    _require(type(row.unknown_evidence) is tuple)
    _require(all(type(item) is str and item in _SIGNAL_LABELS for item in row.unknown_evidence))
    _require(len(set(row.unknown_evidence)) == len(row.unknown_evidence))
    contributions = []
    for item in row.contributions:
        _require(
            type(item) is Contribution
            and type(item.signal) is str
            and item.signal in _SIGNAL_LABELS
            and _valid_int(item.points, -100, 100)
        )
        _require(type(item.reason) is str and item.reason in _CONTRIBUTION_REASONS)
        contributions.append(asdict(item))
    _require(len({item["signal"] for item in contributions}) == len(contributions))
    _require(row.raw_score == row.base_score + sum(item["points"] for item in contributions))
    reasons = [_reason(reason, row) for reason in row.reasons]
    _fixed_decision_requirements(row, reasons, paired=source is not None)
    if anchor is not None:
        validate_anchor(anchor, source)
    record = {
        "position": row.position,
        "finding_id": row.finding_id,
        "category": row.category.value,
        "severity": row.severity.value,
        "base_score": row.base_score,
        "raw_score": row.raw_score,
        "score": row.score,
        "decision": row.decision.value,
        "contributions": contributions,
        "reasons": reasons,
        "unknown_evidence": list(row.unknown_evidence),
        # Full context is emitted only after validate_report_context has paired it
        # with normalized findings; do not copy arbitrary unpaired context strings.
        "context": row.context.to_dict() if source is not None else None,
        "source": _source(source) if source is not None else None,
        "issue_evidence": assess_issue(source).to_dict() if source is not None else None,
        "native_anchor": anchor.to_dict() if anchor is not None else None,
        "context_dimensions": dimensions(row.context) if source is not None else None,
    }
    record["plain_english"] = _plain_questions(record)
    if anchor is not None and anchor.source_context is not None:
        record["plain_english"]["certainty"] += " " + describe_source_context(anchor.source_context)
    if anchor is not None and anchor.secret_source is not None:
        state = anchor.secret_source.state
        labels = {
            SecretSourceState.UNVERIFIED: "The exact secret match span could not be verified.",
            SecretSourceState.CANDIDATE: "A redacted candidate span was observed; authenticity is unknown.",
            SecretSourceState.PUBLIC_EXAMPLE: "The span exactly matches a documented public AWS example.",
            SecretSourceState.SYNTHETIC_MARKER: "The span matches the configured inert test marker rule.",
            SecretSourceState.SECRET_REFERENCE: "The span matches literal GitHub secret-reference syntax.",
        }
        plain = record["plain_english"]
        plain["certainty"] += (
            " " + labels[state] + " No credential was tested, and this does not lift safety gates."
        )
        if state == SecretSourceState.SYNTHETIC_MARKER:
            plain["what"] = "A configured synthetic, non-credential test marker matched."
            plain["why"] = ("This proves the configured scanner rule ran. The existing gate remains "
                            "conservative; this is not evidence of an exposed live credential.")
            plain["correction"] = ("Remove the test marker from the control fixture when testing "
                                   "the clean case. Do not rotate a credential solely for this marker.")
        elif state == SecretSourceState.PUBLIC_EXAMPLE:
            plain["what"] = "A redacted match is identical to an exact documented public AWS example."
            plain["correction"] = ("Review why the public example is present. Rotate only a genuine "
                                   "credential; preserve the existing gate until reviewed.")
        elif state == SecretSourceState.SECRET_REFERENCE:
            plain["what"] = "A redacted match is literal GitHub secret-reference syntax, not its value."
            plain["correction"] = ("Check the workflow's secret usage and permissions locally. "
                                   "Do not expose or test the actual secret.")
    if anchor is not None and source.scanner == Scanner.ZIZMOR:
        fact = anchor.workflow_location
        if fact is None:
            record["plain_english"]["certainty"] += (
                " Exact workflow job or step could not be established from the reported span."
                " Workflow-wide signals are not proof of this step's permissions."
            )
        else:
            details = []
            if fact.job_line is not None:
                details.append(f"Workflow job starts on line {fact.job_line}.")
            if fact.step_index is not None:
                details.append(f"Step {fact.step_index} starts on line {fact.step_line}.")
            if fact.uses_line is not None:
                relation = ("Reported action reference" if fact.reference_association == "DIRECT"
                            else "Enclosing action reference, not necessarily the vulnerable item")
                details.append(f"{relation} on line {fact.uses_line}: {fact.pin_state.lower()}.")
            if fact.permission_line is None:
                details.append("No explicit token permissions were established in this scope.")
            else:
                mode = fact.permission_mode.lower().replace("_", " ")
                details.append(f"{fact.permission_source.title()} permission declaration on line "
                               f"{fact.permission_line}: {mode}.")
                if fact.write_scopes:
                    details.append("Declared write scopes: " + ", ".join(fact.write_scopes) + ".")
            details.append("YAML declarations do not prove effective rights on a deployed runner.")
            record["plain_english"]["certainty"] += " " + " ".join(details)
    return record


def _validated_view(report, scan, anchors=None):
    _require(type(report) is DecisionReport and isinstance(report.decision, Decision))
    _require(type(report.input_valid) is bool and type(report.scan_is_clean) is bool)
    _require(report.scan_status is None or isinstance(report.scan_status, ScanStatus))
    _require(report.policy_digest is None or _matches(report.policy_digest, _DIGEST))
    _require(report.as_of is None or type(report.as_of) is date)
    _require(
        type(report.findings) is tuple
        and type(report.scans) is tuple
        and type(report.reasons) is tuple
        and report.reasons
    )
    _require(
        type(report.conflicting_ids) is tuple
        and all(_matches(item, _ID) for item in report.conflicting_ids)
    )
    if report.input_valid:
        _require(
            report.scan_status is not None
            and report.policy_digest is not None
            and report.as_of is not None
        )
        _require(
            report.scan_is_clean
            == (report.scan_status == ScanStatus.SUCCESS and not report.findings)
        )
    else:
        _require(report.decision == Decision.BLOCK and not report.findings)
    if report.scan_status is None:
        _require(not report.scans and not report.scan_is_clean and not report.conflicting_ids)
    if report.scan_is_clean:
        _require(
            report.scan_status == ScanStatus.SUCCESS
            and not report.findings
            and not report.conflicting_ids
        )
    if scan is not None:
        validate_scan(scan)
        _require(
            scan.status == report.scan_status
            and scan.is_clean == report.scan_is_clean
            and scan.scans == report.scans
            and scan.conflicting_ids == report.conflicting_ids
        )
        if report.input_valid:
            _require(len(scan.findings) == len(report.findings))
            for row, source in zip(report.findings, scan.findings, strict=True):
                _require(
                    type(row) is FindingDecision
                    and (row.finding_id, row.severity, row.category)
                    == (source.finding_id, source.severity, source.category)
                )
            validate_report_context(
                EnrichedReport(
                    scan,
                    tuple(row.context for row in report.findings),
                    report.as_of,
                    report.kev,
                    report.epss,
                )
            )
    if anchors is not None:
        _require(scan is not None and type(anchors) is tuple
                 and len(anchors) == len(report.findings))
    rows = [
        _finding(row, position, scan.findings[position] if scan is not None else None,
                 anchors[position] if anchors is not None else None)
        for position, row in enumerate(report.findings)
    ]
    summaries = [
        _scan_summary(item, len(rows) if report.input_valid else None) for item in report.scans
    ]
    if report.input_valid:
        referenced = {index for item in report.scans for index in item.finding_indexes}
        _require(referenced == set(range(len(rows))))
        ids = Counter(row["finding_id"] for row in rows)
        _require(report.conflicting_ids == tuple(sorted(k for k, v in ids.items() if v > 1)))
        complete = (
            {item.scanner for item in report.scans} == set(Scanner)
            and all(item.status == ScanStatus.SUCCESS for item in report.scans)
            and not report.conflicting_ids
        )
        expected_status = (
            ScanStatus.SUCCESS
            if complete
            else (
                ScanStatus.PARTIAL
                if rows or any(item.status != ScanStatus.FAILED for item in report.scans)
                else ScanStatus.FAILED
            )
        )
        _require(report.scan_status == expected_status)
        expected = (
            max(
                (row.decision for row in report.findings),
                default=Decision.PASS,
                key=_RANK.__getitem__,
            )
            if complete
            else Decision.BLOCK
        )
        _require(report.decision == expected)
        expected_reasons = []
        if not complete:
            expected_reasons.append("SCAN_INCOMPLETE")
        if rows:
            worst = max((row.decision for row in report.findings), key=_RANK.__getitem__)
            expected_reasons.append(f"FINDING_{worst.value}")
        elif complete:
            expected_reasons.append("SCAN_CLEAN")
        _require([reason["code"] for reason in map(_reason, report.reasons)] == expected_reasons)
    if scan is not None and report.input_valid:
        _apply_package_plans(rows, summaries)
    return {
        "schema_version": 1,
        "decision": report.decision.value,
        "scan_status": report.scan_status.value if report.scan_status is not None else None,
        "input_valid": report.input_valid,
        "scan_is_clean": report.scan_is_clean,
        "is_clean": report.is_clean,
        "policy_digest": report.policy_digest,
        "as_of": report.as_of.isoformat() if report.as_of is not None else None,
        "snapshots": {
            "kev": _snapshot(report.kev, report.as_of),
            "epss": _snapshot(report.epss, report.as_of),
        },
        "source_details_included": scan is not None and report.input_valid,
        "context_coverage": context_coverage(row.context for row in report.findings)
        if scan is not None and report.input_valid else None,
        "findings": rows,
        "reasons": [_reason(reason) for reason in report.reasons],
        "scans": summaries,
        "conflicting_ids": list(report.conflicting_ids),
    }


def _view(report, scan, anchors=None):
    try:
        return _validated_view(report, scan, anchors)
    except Exception:  # noqa: BLE001 - never leak malformed input via errors.
        raise ReportValidationError("Report evidence is invalid or inconsistent.") from None


def _json(data):
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def render_json(report: DecisionReport, scan: CombinedReport | None = None,
                  *, anchors=None) -> str:
    """Return structured, normalised decision and optional source evidence."""
    return _json(_view(report, scan, anchors))


def _counts(view):
    count = Counter(row["decision"] for row in view["findings"])
    return {key.value: count[key.value] for key in Decision}


def _status_text(view):
    if not view["input_valid"]:
        return "Evaluation failed. The gate is blocked, regardless of scanner counts."
    if view["scan_status"] != "SUCCESS":
        return "Scanner evidence is incomplete or failed. The gate is blocked."
    if view["is_clean"]:
        return "All four scanner sources reported no findings in the supplied scope."
    if view["decision"] == "PASS":
        return "The policy permits continuation with reported findings; this is not a clean scan."
    if view["decision"] == "WARN":
        return "The policy requires review. Findings remain in the supplied scope."
    return "The policy blocks the pipeline. Review the reasons and reported findings."


_LIMITATION = (
    "A result applies to the supplied scanner evidence and stated context. "
    "It is not proof that code is secure or a finding is exploitable."
)


def _scanner_lines(view):
    for item in view["scans"]:
        status = item["status"]
        detail = item["diagnostic"] or "No reported diagnostic"
        if item["exit_code"] is not None:
            detail += f" (exit {item['exit_code']})"
        if status != "SUCCESS":
            detail += "; coverage incomplete, not a clean result"
        yield item["scanner"], item["version"] or "Not available", status, detail


def _location(source):
    if source is None or source["file_path"] is None:
        return "Location unknown"
    # Keep the original normalized path in structured JSON/SARIF. Show invisible
    # Unicode formatting characters literally in human-facing reports so that
    # a directional override cannot disguise a suffix or reorder a field.
    value = "".join(
        f"\\u{ord(char):04x}" if unicode_category(char) == "Cf" else char
        for char in source["file_path"]
    )
    if source["line_number"] is not None:
        value += f":{source['line_number']}"
    if source["column_number"] is not None:
        value += f":{source['column_number']}"
    if source["metadata"].get("end_line") is not None:
        value += f" to {source['metadata']['end_line']}"
        if source["metadata"].get("end_column") is not None:
            value += f":{source['metadata']['end_column']}"
    return value


def _osv_database_lines(databases):
    """Render only fixed validated database state and source date."""
    if databases is None:
        return []
    result = []
    for row in databases:
        _require(type(row) is dict and row.get("ecosystem") in {"PyPI", "npm"})
        state = row.get("status")
        labels = {
            "VERIFIED": "archive integrity checked; local advisory source available",
            "STALE": "out of date; positive findings retained, clean coverage not established",
            "FUTURE": "newer than the requested evidence date; not used",
            "MISSING": "archive or manifest not available",
            "INVALID": "archive or manifest could not be validated",
            "DIGEST_MISMATCH": "archive bytes do not match the reviewed manifest",
            "CHANGED": "archive changed during scanner execution; report rejected",
        }
        _require(type(state) is str and state in labels)
        day = row.get("source_date")
        if day is not None:
            _require(type(day) is str and date.fromisoformat(day).isoformat() == day)
        result.append(f"OSV {row['ecosystem']}: {labels[state]}"
                      + (f" (source date {day})." if day is not None else "."))
    return result


def _snapshot_rows(view):
    for name, snapshot in view["snapshots"].items():
        if snapshot is not None:
            yield name.upper(), snapshot["status"], snapshot["date"] or "Unknown"


def _context_rows(view):
    counts = view["context_coverage"]
    if counts is None:
        return []
    return [
        (key.replace("_", " ").title(), row["KNOWN"], row["PARTIAL"], row["UNKNOWN"],
         row["NOT_APPLICABLE"])
        for key, row in counts.items()
    ]


def _priority_rows(view):
    return sorted(view["findings"], key=lambda row: (
        -_RANK[Decision(row["decision"])], -row["score"], row["position"]
    ))


def _exact_location(row):
    source = row["source"]
    anchor = row["native_anchor"]
    if source is not None and anchor is not None and anchor["state"] == AnchorState.PIN:
        return f"{_location(source)}:{anchor['line_number']} (verified declaration)"
    return _location(source)


def _apply_package_plans(rows, scans):
    """Summarise all reported fixes for a package without assuming compatibility."""
    osv_complete = any(item["scanner"] == "osv-scanner" and item["status"] == "SUCCESS"
                       for item in scans)
    groups = {}
    for row in rows:
        source = row["source"]
        if source is None or source["package_name"] is None:
            continue
        key = tuple(source[field] for field in (
            "file_path", "package_ecosystem", "package_name", "package_version"
        ))
        groups.setdefault(key, []).append(row)
    for (_, ecosystem, _, _), items in groups.items():
        advisories = [(item["native_anchor"] or {}).get("advisory") for item in items]
        if not osv_complete or any(not fact or not fact["fixed_boundary"] for fact in advisories):
            continue
        try:
            candidate = max((fact["fixed_boundary"] for fact in advisories),
                            key=lambda value: _version(value, ecosystem))
        except (ValueError, TypeError):
            continue
        for item in items:
            item["plain_english"]["correction"] += (
                f" Across the {len(items)} reported " + ("advisory" if len(items) == 1 else "advisories")
                + " for this package "
                f"at this location, the highest verified fixed boundary is {candidate}. "
                "It is a candidate for evaluation, not proof of a compatible or safe update."
            )


def _plain_questions(row):
    """Six readable answers from validated evidence, without changing policy."""
    source, evidence = row["source"], row["issue_evidence"]
    if source is None:
        return {
            "what": "Paired scanner evidence was not supplied.",
            "where": "Unknown",
            "why": "The gate cannot establish the particular issue from this report.",
            "certainty": "Insufficient source evidence.",
            "correction": "Obtain and validate the original scanner evidence.",
            "retest": "Repeat the same authorised scan.",
        }
    anchor = row["native_anchor"]
    advisory = anchor.get("advisory") if anchor is not None else None
    details = []
    context = row["context"]
    correction = evidence["review"]
    what = evidence["mechanism"]
    if source["package_name"] is not None:
        what = (f"{source['package_name']} {source['package_version'] or '(version unknown)'}: "
                + (advisory["title"] if advisory and advisory["title"] else evidence["mechanism"]))
        if advisory:
            details.append("The exact advisory and affected package match the local OSV database.")
            if advisory["fixed_boundary"]:
                correction = (
                    f"This advisory lists {advisory['fixed_boundary']} as the first fixed "
                    "version for the matched affected range. Select a compatible release "
                    "addressing every applicable advisory, update the lockfile and retest."
                )
            else:
                correction = ("No single fixed version was established for this affected "
                              "range. Review the official advisory before choosing an update.")
        path = anchor.get("dependency_path") if anchor else None
        if path:
            chain = " -> ".join(f"{part['name']} {part['version']}" for part in path["steps"])
            details.append(f"Declared dependency path: project -> {chain}.")
            details.append("This is lockfile or project-declaration evidence, not runtime reachability.")
        else:
            details.append("No verified dependency path is available for this package.")
        role = context["dependency_role"]
        scope = context["dependency_scope"]
        if role["state"] == "KNOWN":
            details.append(
                "This package is explicitly declared in pyproject.toml and matches the pinned lockfile."
                if role["reason"] == "PIP_PROJECT_DECLARATION"
                else f"Dependency relationship: {role['value'].lower()}."
            )
        if scope["state"] == "KNOWN":
            details.append(
                "The project declares this as a runtime dependency, not just a development tool."
                if scope["reason"] == "PIP_PROJECT_RUNTIME_DECLARATION"
                else f"Declared dependency environment: {scope['value'].lower()}."
            )
        if context["source_import"]["value"] is True:
            details.append("A static source import was observed; runtime reachability is not proven.")
            sites = context.get("source_import_sites", ())
            if sites:
                locations = [
                    "".join(f"\\u{ord(c):04x}" if unicode_category(c) == "Cf" else c
                            for c in path) + f":{line}"
                    for path, line in sites
                ]
                details.append("First checked import statement per file: " + ", ".join(locations) + ".")
        else:
            import_limits = {
                "IMPORT_IDENTITY_UNVERIFIED":
                    "The source import cannot be paired with this exact pinned package.",
                "IMPORT_VERSION_AMBIGUOUS":
                    "Several versions of this package are pinned; the source import cannot "
                    "be assigned to this version without exact resolution evidence.",
                "IMPORT_MODULE_AMBIGUOUS":
                    "More than one pinned distribution maps to the same import namespace.",
                "IMPORT_LOCAL_SHADOW_POSSIBLE":
                    "A matching local module could shadow the dependency; import resolution is unknown.",
                "IMPORT_ATTRIBUTE_UNRESOLVED":
                    "An imported attribute might be a submodule; static syntax cannot establish that.",
                "IMPORT_DYNAMIC_UNRESOLVED":
                    "Dynamic or CommonJS import syntax was observed; its exact target is not established.",
            }
            limitation = import_limits.get(context["source_import"]["reason"])
            if limitation:
                details.append(limitation + " No import score adjustment is applied.")
        kev = context["exploitation"]["kev_listed"]
        if kev["value"] is True:
            details.append("CISA lists a related CVE as known exploited; the fixed safety rule blocks.")
        elif kev["value"] is False:
            details.append("The CVE was not listed in the supplied KEV snapshot; this is not proof of safety.")
        scores = [item["epss_probability"]["value"] for item in context["exploitation"]["cves"]
                  if item["epss_probability"]["state"] == "KNOWN"]
        if scores:
            details.append(
                f"Highest available EPSS estimate: {max(scores):.2%} chance of observed "
                "exploitation in the next 30 days; not the probability this application will be attacked."
            )
    elif row["category"] == Category.WORKFLOW.value:
        workflow = context["workflow_privilege"]
        if workflow.get("job_start_line") is not None:
            details.append(f"Evidence concerns the job starting on line {workflow['job_start_line']}.")
        if workflow["write_permissions"]["value"] is True:
            details.append("The workflow or scoped job declares write permissions, increasing impact.")
        elif workflow["write_permissions"]["value"] is False:
            details.append("No write permissions were observed in the scoped declarations.")
        if workflow["unpinned_actions"]["value"] is True:
            details.append("The action references are mutable.")
        if workflow["risky_triggers"]["value"]:
            details.append("Selected risky workflow triggers were observed.")
    if row["unknown_evidence"]:
        details.append("Still unknown: " + ", ".join(_SIGNAL_LABELS[key]
                                                      for key in row["unknown_evidence"]) + ".")
    certainty = (
        "Source and advisory evidence are corroborated; exploitability is not established."
        if advisory else
        "The reported source location was checked; exploitability is not established."
        if anchor is not None and anchor["state"] != AnchorState.UNKNOWN
        else "Scanner-reported evidence only; source or exploitability has not been established."
    )
    return {
        "what": what,
        "where": _exact_location(row),
        "why": " ".join([evidence["possible_impact"], *details]),
        "certainty": certainty,
        "correction": correction,
        "retest": evidence["retest"],
    }


def _finding_text(row):
    source = row["source"]
    lines = [
        f"Finding {row['position'] + 1}: {row['decision']} ({row['severity']} scanner severity)",
        f"Category: {row['category']} | Score: {row['score']}/100 | ID: {row['finding_id']}",
    ]
    plain = row["plain_english"]
    for key, label in (
        ("what", "What is wrong?"), ("where", "Where is it?"),
        ("why", "Why does it matter here?"), ("certainty", "How certain are we?"),
        ("correction", "What should be corrected?"), ("retest", "How can we check the fix?"),
    ):
        lines.append(f"{label} {plain[key]}")
    if source is None:
        lines.append("Paired scanner source details not supplied.")
    else:
        lines.extend(
            [
                f"Scanner: {source['scanner']} | Rule: {source['rule_id']}",
                source["message"],
                f"Location: {_exact_location(row)}",
            ]
        )
        if source["package_name"] is not None:
            lines.append(
                f"Package: {source['package_name']} "
                f"({source['package_ecosystem']}, "
                f"{source['package_version'] or 'version unknown'})"
            )
        if source["vulnerability_ids"]:
            lines.append("Advisories: " + ", ".join(source["vulnerability_ids"]))
        anchor = row["native_anchor"]
        if anchor is not None:
            labels = {
                AnchorState.UNKNOWN: "No source location available.",
                AnchorState.FILE: "Reported file exists in the scanned snapshot.",
                AnchorState.LINE: "Reported line bounds exist in the scanned snapshot.",
                AnchorState.PIN: "Exact package and version declaration found in the snapshot.",
                AnchorState.PACKAGE: "Exact package and version found in the lockfile.",
                AnchorState.MUTABLE_REF: "Mutable action reference observed at the reported line.",
            }
            lines.append(f"Source check: {labels[anchor['state']]}")
            if anchor["state"] == AnchorState.PIN:
                lines.append(f"Exact declaration: {source['file_path']}:{anchor['line_number']}")
        else:
            lines.append("Source check: saved evidence only; snapshot not inspected in this run.")
        evidence = row["issue_evidence"]
        lines.extend([
            f"Scanner location precision: {evidence['location_precision']}",
            f"Reported mechanism: {evidence['mechanism']}",
            f"Possible impact: {evidence['possible_impact']}",
            f"Review / correction: {evidence['review']}",
            f"Retest: {evidence['retest']}",
            "Verification: " + row["plain_english"]["certainty"],
        ])
    lines.extend(f"- {item['message']}" for item in row["reasons"])
    if row["context"] is not None:
        context = row["context"]
        job_line = context["workflow_privilege"].get("job_start_line")
        if job_line is not None:
            lines.append(f"Context scope: workflow job starting at line {job_line}.")
        labels = context.get("source_import_files", [])
        if labels:
            safe_labels = [
                "".join(f"\\u{ord(c):04x}" if unicode_category(c) == "Cf" else c for c in label)
                for label in labels
            ]
            lines.append("Static import observed in: " + ", ".join(safe_labels))
        if row["context_dimensions"]:
            lines.append("Context availability: " + ", ".join(
                f"{key.replace('_', ' ')}={state}"
                for key, state in row["context_dimensions"].items()
                if state != "NOT_APPLICABLE"
            ))
        unknown_sources = {
            "dependency_role": context["dependency_role"],
            "dependency_scope": context["dependency_scope"],
            "source_import": context["source_import"],
            "secret_location": context["secret_location"],
            "kev_listed": context["exploitation"]["kev_listed"],
            "workflow_write_permissions": context["workflow_privilege"]["write_permissions"],
            "workflow_risky_triggers": context["workflow_privilege"]["risky_triggers"],
            "workflow_unpinned_actions": context["workflow_privilege"]["unpinned_actions"],
        }
        unknown = [f"{_SIGNAL_LABELS[key]}: {record['reason']}"
                   for key, record in unknown_sources.items() if record["state"] == "UNKNOWN"]
        if unknown:
            lines.append("Missing evidence reasons: " + "; ".join(unknown))
    if row["contributions"]:
        lines.append("Context adjustments:")
        for item in row["contributions"]:
            lines.append(
                f"  {_SIGNAL_LABELS[item['signal']]}: {item['points']:+d}. {item['reason']}"
            )
    if row["unknown_evidence"]:
        lines.append(
            "Unknown evidence: "
            + ", ".join(_SIGNAL_LABELS[item] for item in row["unknown_evidence"])
        )
    return lines


def render_text(report: DecisionReport, scan: CombinedReport | None = None,
                  *, anchors=None, databases=None) -> str:
    """A plain British-English report suitable for a terminal or local file."""
    view = _view(report, scan, anchors)
    counts = _counts(view)
    lines = [
        "OpenSecGate security gate report",
        ("Evidence mode: native static scan of a checked source snapshot." if anchors is not None
         else "Evidence mode: saved or unpaired scanner evidence; no new live scan established."),
        f"Decision: {view['decision']}",
        _status_text(view),
        f"Scan status: {view['scan_status'] or 'Not available'}",
        (
            f"Evaluated findings: {len(view['findings'])} "
            f"(PASS {counts['PASS']}, WARN {counts['WARN']}, BLOCK {counts['BLOCK']})"
        ),
        f"Policy SHA-256: {view['policy_digest'] or 'Not available'}",
        f"Evidence date: {view['as_of'] or 'Not available'}",
        "",
        "Decision reasons",
        *(f"- {item['message']}" for item in view["reasons"]),
        "",
        "Scanner status",
        *(
            f"- {name} {version}: {status}. {detail}."
            for name, version, status, detail in _scanner_lines(view)
        ),
    ]
    if not view["scans"]:
        lines.append("No validated scanner summaries available.")
    database_lines = _osv_database_lines(databases)
    if database_lines:
        lines.extend(["", "Offline advisory database", *database_lines])
    if list(_snapshot_rows(view)):
        lines.extend(["", "Threat intelligence evidence"])
        for name, status, day in _snapshot_rows(view):
            lines.append(f"- {name}: {status}, source date {day}")
        lines.append("Stale KEV matches remain safety blockers; stale absence and EPSS are unknown.")
    if _context_rows(view):
        lines.extend(["", "Context completeness (not scanner coverage)"])
        for label, known, partial, unknown, na in _context_rows(view):
            lines.append(f"- {label}: known {known}, partial {partial}, unknown {unknown}, "
                         f"not applicable {na}")
    if view["findings"]:
        lines.extend(["", "Issues in priority order"])
        for row in _priority_rows(view):
            rule = row["source"]["rule_id"] if row["source"] is not None else "Unknown rule"
            lines.append(f"- {row['decision']} {row['score']}/100 | "
                         f"{_exact_location(row)} | {rule}")
    for row in _priority_rows(view):
        lines.extend(["", *_finding_text(row)])
    if not view["source_details_included"] and view["findings"]:
        lines.append("Full structured context and source details require paired scanner evidence.")
    lines.extend(["", _LIMITATION])
    return "\n".join(lines) + "\n"


def render_summary(report: DecisionReport, scan: CombinedReport | None = None,
                  *, anchors=None) -> str:
    """Safe Markdown summary for GitHub; deliberately omits all source-controlled prose."""
    view = _view(report, scan, anchors)
    counts = _counts(view)
    lines = [
        "## OpenSecGate security gate",
        "",
        f"**Decision: {view['decision']}**",
        "",
        _status_text(view),
        "",
        (
            f"Evaluated findings: {len(view['findings'])} "
            f"(PASS {counts['PASS']}, WARN {counts['WARN']}, BLOCK {counts['BLOCK']})."
        ),
        "",
        "| Scanner | Version | Status | Diagnostic |",
        "| --- | --- | --- | --- |",
        *(
            f"| {name} | {version} | {status} | {detail} |"
            for name, version, status, detail in _scanner_lines(view)
        ),
    ]
    if not view["scans"]:
        lines.append("| Not available | â€” | Unknown | No validated scanner summary |")
    lines.extend(
        [
            "",
            "### Decision reasons",
            "",
            *(f"- {item['message']}" for item in view["reasons"]),
            "",
            ("For exact file/line, rule, context and verification status, open report.html "
             "or report.sarif from the evidence artifacts."),
            "",
            _LIMITATION,
        ]
    )
    return "\n".join(lines) + "\n"


def render_html(report: DecisionReport, scan: CombinedReport | None = None,
                *, anchors=None, databases=None) -> str:
    """Render the validated evidence as an offline, read-only security report."""
    view = _view(report, scan, anchors)
    counts = _counts(view)
    status = view["decision"]
    complete = view["input_valid"] and view["scan_status"] == "SUCCESS"
    priority = _priority_rows(view)
    severity_counts = Counter(row["severity"] for row in priority)
    scanner_names = {name.value for name in Scanner}
    scanner_success = len({
        row["scanner"] for row in view["scans"]
        if row["scanner"] in scanner_names and row["status"] == "SUCCESS"
    })
    # Escape all text and render invisible directional marks literally. No arbitrary
    # source text, snippets, credential values, URL attributes or scanner JSON here.
    def esc(value):
        text = "".join(
            f"\\u{ord(char):04x}" if unicode_category(char) == "Cf" else char
            for char in str(value)
        )
        return escape(text, quote=True)

    def badge(value, kind="gate"):
        return f'<span class="badge {kind}-{esc(value.lower())}">{esc(value)}</span>'

    def cell(label, content):
        return f'<div class="fact"><dt>{esc(label)}</dt><dd>{content}</dd></div>'

    def item_list(values):
        return "<ul>" + "".join(f"<li>{esc(value)}</li>" for value in values) + "</ul>"

    def finding_reference(row):
        # Display only identifiers already supplied by the paired scanner. Registry
        # lookups are fixed-origin text, never executable/link attributes or a fetch.
        source = row["source"]
        if source is None:
            return '<p class="finding-reference">Reference unavailable: scanner source not paired.</p>'
        ids = sorted(set(source["vulnerability_ids"]))
        cves = [item for item in ids if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", item)]
        if cves:
            label, identifiers = "Reported CVE", cves
            references = ["https://www.cve.org/CVERecord?id=" + item for item in cves]
        elif row["category"] == Category.DEPENDENCY.value:
            label = "Advisory ID (no CVE reported)"
            identifiers = ids or [source["rule_id"]]
            references = []
            for item in identifiers:
                if re.fullmatch(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}", item):
                    references.append("https://github.com/advisories/" + item)
                elif re.fullmatch(r"PYSEC-[0-9]{4}-[0-9]+", item):
                    references.append("https://osv.dev/vulnerability/" + item)
        else:
            label, identifiers, references = "Scanner rule", [source["rule_id"]], []
        lookup = "".join(
            f'<span class="registry-reference">Registry lookup (copy): {esc(url)}</span>'
            for url in references
        )
        return (
            f'<p class="finding-reference"><strong>{esc(label)}:</strong> '
            f'<span class="mono">{esc(", ".join(identifiers))}</span>{lookup}</p>'
        )

    def decision_explanation(row):
        # Summarise the already validated policy result, without recalculating it.
        points = [
            f"{item['points']:+d} {_SIGNAL_LABELS[item['signal']].lower()}"
            for item in row["contributions"] if item["points"] != 0
        ]
        arithmetic = f"Base {row['base_score']}"
        if points:
            arithmetic += "; " + ", ".join(points)
        else:
            arithmetic += "; no weighted context adjustment"
        arithmetic += f". Score {row['score']}/100"
        if row["raw_score"] != row["score"]:
            arithmetic += f" (raw {row['raw_score']}, bounded to 0-100)"
        reasons = [
            _REASONS[item["code"]] for item in row["reasons"] if item["code"] in {
                "KEV_BLOCK", "LIVE_SECRET_BLOCK", "SECRET_REVIEW",
                "UNKNOWN_SEVERITY", "UNKNOWN_CONTEXT",
            }
        ]
        fixed = any(item["code"] in {"KEV_BLOCK", "LIVE_SECRET_BLOCK"}
                    for item in row["reasons"])
        if row["decision"] == "BLOCK" and not fixed:
            reasons.insert(0, "The configured weighted-score policy selected BLOCK.")
        elif not reasons:
            reasons = ["The configured score thresholds determined this finding's decision."]
        return arithmetic + ". " + " ".join(reasons)

    def dependency_facts(row):
        source, context = row["source"], row["context"]
        if not source or not context or row["category"] != Category.DEPENDENCY.value:
            return ""
        anchor = row["native_anchor"] or {}
        advisory, path = anchor.get("advisory"), anchor.get("dependency_path")
        role, scope = context["dependency_role"], context["dependency_scope"]
        imported = context["source_import"]
        facts = [
            ("Advisory match", "Exact package/version matches verified local advisory."
             if advisory else "Scanner-reported; original advisory not corroborated here."),
            ("Dependency path", "project → " + " → ".join(
                f"{part['name']} {part['version']}" for part in path["steps"])
             if path else "No verified dependency path available."),
            ("Declared relationship", str(role["value"]).title() if role["state"] == "KNOWN"
             else "Unknown — no verified direct/transitive evidence."),
            ("Declared environment", str(scope["value"]).title() if scope["state"] == "KNOWN"
             else "Unknown — runtime/development scope not established."),
        ]
        limits = {
            "IMPORT_IDENTITY_UNVERIFIED": "Exact pinned package could not be paired.",
            "IMPORT_VERSION_AMBIGUOUS": "Multiple pinned versions; exact import version unknown.",
            "IMPORT_MODULE_AMBIGUOUS": "Multiple distributions share the import namespace.",
            "IMPORT_LOCAL_SHADOW_POSSIBLE": "A local module could shadow the dependency.",
            "IMPORT_ATTRIBUTE_UNRESOLVED": "Imported attribute may not be a submodule.",
            "IMPORT_DYNAMIC_UNRESOLVED": "Dynamic or CommonJS import target unresolved.",
            "NO_IMPORT_MAPPING": "No verified package-to-module mapping.",
            "NO_SOURCE_SCOPE": "No verified source scope available.",
            "INCOMPLETE_SOURCE_SCOPE": "Some source files could not be parsed.",
        }
        if imported["value"] is True:
            sites, files = context.get("source_import_sites", ()), context.get("source_import_files", ())
            loc = ", ".join(f"{file}:{line}" for file, line in sites) if sites else ", ".join(files)
            import_text = "Static import observed" + (f" at {loc}" if loc else "") + "."
            import_text += " Runtime reachability is not proven."
        elif imported["value"] is False:
            import_text = "No static import found in supplied source; no discount applied."
        else:
            import_text = "Unknown — " + limits.get(imported["reason"], "exact import not established.")
            import_text += " No import score adjustment."
        facts.append(("Source use", import_text))
        kev = context["exploitation"]["kev_listed"]
        facts.append(("Known exploitation", "Related CVE appears on CISA KEV."
                      if kev["value"] is True else "Not listed in supplied KEV; not proof of safety."
                      if kev["value"] is False else "Unknown — no verified KEV match or absence."))
        scores = [item["epss_probability"]["value"] for item in context["exploitation"]["cves"]
                  if item["epss_probability"]["state"] == "KNOWN"]
        facts.append(("EPSS", f"Highest related CVE estimate: {max(scores):.2%}; "
                      "not this application's attack probability." if scores else "Unknown."))
        return '<dl class="evidence-facts">' + "".join(cell(k, esc(v)) for k, v in facts) + '</dl>'

    def concise_evidence(row):
        source, context, anchor = row["source"], row["context"], row["native_anchor"] or {}
        if source is None:
            return "Original scanner source not paired. Obtain the evidence before fixing."
        facts = []
        if anchor.get("state") and anchor["state"] != AnchorState.UNKNOWN:
            facts.append("Reported location checked against the scanned files.")
        else:
            facts.append("Scanner-reported location; independent source check unavailable.")
        if row["category"] == Category.DEPENDENCY.value and context is not None:
            if anchor.get("advisory"):
                facts.append("Exact version matches the supplied advisory.")
            observed = context["source_import"]
            if observed["value"] is True:
                sites = context.get("source_import_sites", ())
                paths = context.get("source_import_files", ())
                loc = ", ".join(f"{file}:{line}" for file, line in sites) if sites else ", ".join(paths)
                facts.append("Static import" + (f" at {loc}" if loc else " observed") + ".")
            elif observed["value"] is None:
                reasons = {
                    "IMPORT_LOCAL_SHADOW_POSSIBLE": "A local file may shadow the dependency.",
                    "IMPORT_DYNAMIC_UNRESOLVED": "Dynamic import target could not be confirmed.",
                    "IMPORT_VERSION_AMBIGUOUS": "The exact imported package version is unclear.",
                    "IMPORT_MODULE_AMBIGUOUS": "The import namespace has multiple possible owners.",
                    "IMPORT_ATTRIBUTE_UNRESOLVED": "The import may be an attribute, not a module.",
                }
                facts.append("Source use unknown. " + reasons.get(
                    observed["reason"], "No verified import evidence available."
                ))
            else:
                facts.append("No static import observed; not proof that the package is unused.")
        workflow = anchor.get("workflow_location")
        if workflow:
            exact = []
            if workflow.get("job_line") is not None:
                exact.append(f"job at line {workflow['job_line']}")
            if workflow.get("uses_line") is not None:
                exact.append(f"action reference at line {workflow['uses_line']}")
            if exact:
                facts.append("Verified " + ", ".join(exact) + ".")
        syntax = anchor.get("source_context")
        if syntax and syntax.get("status") == "VERIFIED_SYNTAX":
            line = syntax.get("statement_start_line")
            if line is not None:
                facts.append(f"Enclosing statement starts at line {line}.")
        secret = anchor.get("secret_source")
        if secret and secret.get("state") == "EXACT_CONTROLLED_MARKER_RULE_OBSERVED":
            facts.append("Inert test marker; no live credential verified.")
        return " ".join(facts) + " Exploitability is not proven."

    def table(headers, rows, label):
        cols = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
        return (
            f'<div class="table-scroll" role="region" aria-label="{esc(label)}" tabindex="0">'
            f'<table><caption class="sr-only">{esc(label)}</caption>'
            f'<thead><tr>{cols}</tr></thead><tbody>{rows}</tbody></table></div>'
        )

    gate_titles = {
        "PASS": "Continue under the evaluated policy",
        "WARN": "Review required before proceeding",
        "BLOCK": "Do not continue under this policy",
    }
    if not complete:
        heading = "Evaluation blocked: evidence incomplete or invalid"
        evidence_warning = (
            "This is an operational block. Do not interpret missing evidence or zero evaluated "
            "findings as a clean scan. Resolve the scanner or evaluation failure and repeat."
        )
    else:
        heading = gate_titles[status]
        evidence_warning = (
            "This report describes recorded findings, not a guarantee of security or exploitability."
        )
    evidence_mode = (
        "Native static scan evidence with source checks."
        if anchors is not None
        else "Saved or unpaired evidence; no new live scan established."
    )
    source_note = (
        "Paired normalised findings and context available."
        if view["source_details_included"]
        else "Paired scanner source details not supplied."
    )
    reasons = item_list(item["message"] for item in view["reasons"])
    gaps = [f"{name}: {state}. {detail}" for name, _, state, detail in _scanner_lines(view)
            if state != "SUCCESS"]
    operational_summary = (
        '<section class="operational-summary"><h3>Evidence to resolve before proceeding</h3>'
        + item_list(gaps or [item["message"] for item in view["reasons"]]) + '</section>'
        if not complete else ""
    )

    scanner_rows = "".join(
        f'<tr><th scope="row">{esc(name)}</th><td>{esc(version)}</td>'
        f'<td>{badge(state, "scan")}</td><td>{esc(detail)}</td>'
        f'<td class="number">{esc(summary["finding_count"])}</td></tr>'
        for (name, version, state, detail), summary in zip(
            _scanner_lines(view), view["scans"], strict=True
        )
    )
    if not scanner_rows:
        scanner_rows = '<tr><td colspan="5">No validated scanner summaries available.</td></tr>'
    scanner_table = table(
        ("Scanner", "Version", "Run status", "Diagnostic / exit", "Reported findings"),
        scanner_rows, "Scanner execution evidence"
    )
    database_lines = _osv_database_lines(databases)
    database_html = (
        '<h3>Offline advisory database</h3>' + item_list(database_lines)
        if database_lines else '<p class="muted">No offline advisory database status supplied.</p>'
    )
    snapshot_lines = [
        f"{name}: {state}, source date {day}" for name, state, day in _snapshot_rows(view)
    ]
    intel_html = (
        '<h3>Threat intelligence evidence</h3>' + item_list(snapshot_lines) +
        "<p>Stale KEV matches remain safety blockers; stale absence and EPSS are unknown.</p>"
        if snapshot_lines else '<p class="muted">No threat intelligence snapshot supplied.</p>'
    )
    context_rows = "".join(
        f'<tr><th scope="row">{esc(label)}</th><td class="number">{known}</td>'
        f'<td class="number">{partial}</td><td class="number">{unknown}</td>'
        f'<td class="number">{na}</td></tr>'
        for label, known, partial, unknown, na in _context_rows(view)
    )
    context_html = (
        table(("Dimension", "Known", "Partial", "Unknown", "Not applicable"),
              context_rows, "Context completeness by evidence dimension")
        if context_rows else '<p class="muted">No paired context completeness data available.</p>'
    )
    severity_order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
    severity_html = " ".join(
        f'<span class="severity-count">{badge(level, "severity")} <b>{severity_counts[level]}</b></span>'
        for level in severity_order
    )
    priority_rows = "".join(
        f'<tr><th class="finding-ref" scope="row">#{row["position"] + 1}</th>'
        f'<td class="rule">{esc(row["plain_english"]["what"])}'
        f'<span class="rule-ref">{esc(row["source"]["rule_id"] if row["source"] else "Unknown rule")}</span></td>'
        f'<td class="mono">{esc(_exact_location(row))}</td>'
        f'<td>{badge(row["severity"], "severity")}</td>'
        f'<td>{badge(row["decision"])} <b>{row["score"]}/100</b></td></tr>'
        for row in priority
    )
    if not priority_rows:
        priority_rows = '<tr><td colspan="5">No evaluated findings available.</td></tr>'
    priority_html = table(("#", "Issue / rule or advisory", "Exact reported location",
                           "Scanner severity", "Policy decision / score"),
                          priority_rows, "Issues in priority order")

    finding_cards = []
    audit_rows = []
    for rank, row in enumerate(priority, 1):
        plain = row["plain_english"]
        source = row["source"]
        source_cells = (
            cell("Scanner / rule", esc(source["scanner"]) + " / " + esc(source["rule_id"]))
            + cell("Reported category", esc(row["category"]))
            if source else cell("Source pairing", "Paired scanner source details not supplied.")
        )
        if source and source["package_name"] is not None:
            package = (
                f"{source['package_name']} {source['package_version'] or '(version unknown)'} "
                f"({source['package_ecosystem']})"
            )
            source_cells += cell("Affected package", esc(package))
        if source and source["vulnerability_ids"]:
            source_cells += cell("Advisory identifiers", esc(", ".join(source["vulnerability_ids"])))
        if row["issue_evidence"] is not None:
            source_cells += cell("Reported location precision",
                                 esc(row["issue_evidence"]["location_precision"]))
        source_cells += cell("Finding ID", f'<span class="mono">{esc(row["finding_id"])}</span>')
        source_cells += cell("Score calculation", esc(
            f"Base {row['base_score']} + context = raw {row['raw_score']}; "
            f"weighted score {row['score']}/100. Fixed safety rules may override this score."
        ))
        reason_list = item_list(item["message"] for item in row["reasons"])
        unknowns = (
            '<h5>Unknown applicable evidence</h5>' +
            item_list(_SIGNAL_LABELS[key] for key in row["unknown_evidence"])
            if row["unknown_evidence"] else
            '<p class="muted">No applicable unknown context signals recorded in this decision.</p>'
        )
        if not view["source_details_included"]:
            unknowns = '<p>Source and context facts are unpaired; do not infer completeness.</p>'
        adjustment_rows = "".join(
            f'<tr><th scope="row">{esc(_SIGNAL_LABELS[item["signal"]])}</th>'
            f'<td class="number">{item["points"]:+d}</td><td>{esc(item["reason"])}</td></tr>'
            for item in row["contributions"]
        )
        adjustments = (
            table(("Context signal", "Points", "Evidence / reasoning"), adjustment_rows,
                  f"Context adjustments for finding {row['position'] + 1}")
            if adjustment_rows else '<p class="muted">No weighted context adjustments recorded.</p>'
        )
        # Further technical detail comes from the same validated text renderer, with
        # headings selected rather than re-exposing scanner-provided messages.
        prefixes = ("Source check:", "Exact declaration:", "Context scope:",
                    "Static import observed in:", "Context availability:",
                    "Missing evidence reasons:")
        specific = [line for line in _finding_text(row) if line.startswith(prefixes)]
        additional = item_list(specific) if specific else ""
        context_facts = dependency_facts(row)
        correction = plain["correction"]
        if "Across the 1 reported advisory for this package" in correction:
            correction = correction.split(" Across the 1 reported advisory", 1)[0]
        impact = (row["issue_evidence"]["possible_impact"]
                  if context_facts and row["issue_evidence"] else plain["why"])
        finding_cards.append(
            f'<article class="finding" aria-labelledby="finding-{row["position"] + 1}">'
            '<div class="finding-header">'
            f'<span class="eyebrow">PRIORITY {rank} · FINDING #{row["position"] + 1}</span>'
            f'<div class="finding-labels"><span>Policy {badge(row["decision"])}</span>'
            f'<span>Scanner severity {badge(row["severity"], "severity")}</span></div></div>'
            f'<h3 id="finding-{row["position"] + 1}">{esc(plain["what"])}</h3>'
            f'{finding_reference(row)}'
            '<dl class="location-fact">'
            + cell("Location", f'<span class="mono">{esc(plain["where"])}</span>') +
            '</dl><div class="fix-steps">'
            f'<section class="decision-explanation"><h4>Why {esc(row["decision"])}?</h4>'
            f'<p>{esc(decision_explanation(row))}</p></section>'
            f'<section><h4>What is the risk?</h4><p>{esc(impact)}</p></section>'
            f'<section class="next-step"><h4>What to do</h4><p>{esc(correction)}</p></section>'
            f'<section><h4>How to check the fix</h4><p>{esc(plain["retest"])}</p></section>'
            f'<section class="confidence"><h4>What we verified</h4><p>{esc(concise_evidence(row))}</p></section>'
            '</div></article>'
        )
        audit_rows.append(
            f'<section class="technical"><h3>Finding #{row["position"] + 1} — decision evidence</h3>'
            f'<dl class="facts">{source_cells}</dl>{context_facts}'
            f'<h4>Evidence confidence</h4><p>{esc(plain["certainty"])}</p>'
            f'<h4>Decision rationale</h4>{reason_list}{unknowns}{additional}{adjustments}</section>'
        )
    findings_html = "".join(finding_cards) or (
        "<p>No evaluated findings available. See the scanner and evaluation status above.</p>"
        if not complete else
        "<p>No findings were reported by the four successful scanner sources in this scope.</p>"
    )
    gate_metrics = " ".join(
        f'<span>{badge(level)} <b>{counts[level]}</b></span>' for level in ("BLOCK", "WARN", "PASS")
    )
    audit_html = "".join(audit_rows) or "<p>No per-finding decision trace available.</p>"
    styles = """
:root{color-scheme:light;--ink:#192737;--muted:#485766;--line:#d4dbe1;--navy:#17334b;
--red:#a1232c;--amber:#795000;--green:#1b6442}
*{box-sizing:border-box}html{font-size:15px}body{margin:0;background:#fff;color:var(--ink);
font:1rem/1.58 "Segoe UI",Arial,sans-serif}
.report,.mast-inner{max-width:900px;margin:auto;padding:0 clamp(18px,4vw,48px)}
.masthead{padding:20px 0 15px}.mast-inner{display:flex;justify-content:space-between;gap:12px;
align-items:baseline;flex-wrap:wrap}.brand{font-size:1.2rem;font-weight:770;letter-spacing:-.01em;
color:var(--navy)}.brand small{font-size:.82rem;font-weight:500;color:var(--muted);margin-left:12px}
.mast-note{font-size:.8rem;color:var(--muted)}.report{padding-bottom:36px}
h1,h2,h3,h4,h5{line-height:1.28;overflow-wrap:anywhere;margin:0 0 .55rem}
h1{font-size:clamp(1.65rem,4vw,2.2rem);letter-spacing:-.025em;font-weight:720;color:var(--navy)}
h2{font-size:1.27rem;font-weight:710;padding-bottom:8px;border-bottom:1px solid var(--line);color:var(--navy)}
h3{font-size:1.12rem;font-weight:700}h4{font-size:.92rem;font-weight:700;color:var(--navy)}
h5{font-size:.88rem}p{margin:.35rem 0 .75rem;overflow-wrap:anywhere}
ul{padding-left:1.3rem;margin:.35rem 0 .85rem}li{margin-bottom:.25rem;overflow-wrap:anywhere}
.intro{border-top:2px solid var(--navy);padding-top:20px;margin:0 0 27px}
.eyebrow{font-size:.74rem;font-weight:690;letter-spacing:.055em;color:var(--muted)}
.hero{border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:13px 0;
margin:12px 0 10px;display:grid;grid-template-columns:120px 1fr;gap:12px;align-items:start}
.hero h2{border:0;padding:0;margin:0 0 4px;font-size:1.18rem;color:var(--ink)}
.hero p{margin:.18rem 0}.hero-decision .eyebrow{display:block;margin-bottom:5px}
.hero-decision .badge{font-size:.88rem}
.muted,.subtext{color:var(--muted)}.subtext{font-size:.86rem}
.badge{display:inline-block;border-left:3px solid currentColor;padding:.12rem .35rem;
font-size:.75rem;line-height:1.24;font-weight:730;white-space:nowrap;letter-spacing:.015em}
.gate-block,.severity-critical,.severity-high,.scan-failed{color:var(--red);background:#fff2f2}
.gate-warn,.severity-medium,.scan-partial{color:var(--amber);background:#fff7e8}
.gate-pass,.severity-low,.scan-success{color:var(--green);background:#edf7f1}
.severity-info,.severity-unknown{color:#465766;background:#f1f4f6}
.metrics,.severity-strip{display:flex;flex-wrap:wrap;gap:8px 20px;align-items:baseline;
margin:8px 0;font-size:.9rem;font-variant-numeric:tabular-nums}.metrics>span,.severity-count{white-space:nowrap}
.metrics .metric-total{font-weight:700;color:var(--navy);margin-right:4px}
.summary-label{font-size:.78rem;color:var(--muted);font-weight:650}
.operational-summary{border-left:3px solid var(--red);padding:6px 12px;margin:10px 0}
.operational-summary h3{font-size:.97rem;margin:0 0 4px}.operational-summary ul{margin:.15rem 0}
.meta{font-size:.84rem;color:var(--muted);display:flex;flex-wrap:wrap;gap:4px 18px;margin:10px 0}
.section{margin:24px 0;padding:0}.facts,.evidence-facts,.location-fact{margin:7px 0 12px}
.fact{display:grid;grid-template-columns:minmax(120px,170px) minmax(0,1fr);gap:12px;
align-items:baseline;padding:6px 0;border-bottom:1px solid #e7ebee;min-width:0}
dt{font-size:.87rem;font-weight:690;color:var(--muted);margin:0}
dd{margin:0;overflow-wrap:anywhere;min-width:0}.location-fact .fact{border-top:1px solid var(--line);
border-bottom:1px solid var(--line);padding:8px 0}.location-fact dt{color:var(--navy)}
.mono{font-family:Consolas,"Liberation Mono",ui-monospace,monospace;font-size:.88rem;
overflow-wrap:anywhere;word-break:break-word}.table-scroll{overflow-x:auto;margin:9px 0;
max-width:100%;border-top:2px solid var(--navy);border-bottom:1px solid var(--line)}
.table-scroll:focus{outline:2px solid var(--navy)}
table{width:100%;border-collapse:collapse;table-layout:auto;font-size:.88rem;background:white}
thead th{background:#f0f3f5;color:var(--navy);font-weight:720;vertical-align:bottom}
th,td{text-align:left;padding:8px 9px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:0}
.number{text-align:right;font-variant-numeric:tabular-nums}.rule{font-weight:650}
.finding-ref{white-space:nowrap;min-width:44px;overflow-wrap:normal}.rule-ref{display:block;font-weight:500;color:var(--muted);font-size:.8rem;margin-top:2px;overflow-wrap:anywhere}
.finding{border-top:2px solid var(--navy);padding:12px 0 18px;margin:18px 0 26px}
.finding-header{display:flex;justify-content:space-between;gap:10px;align-items:baseline;flex-wrap:wrap;margin-bottom:9px}
.finding-labels{display:flex;gap:10px;flex-wrap:wrap;align-items:center;font-size:.79rem;color:var(--muted)}
.finding h3{font-size:1.3rem;line-height:1.35;color:var(--navy);margin-bottom:9px}
.finding-reference{font-size:.88rem;color:var(--navy);margin:0 0 8px;break-inside:avoid}
.registry-reference{display:block;color:var(--muted);font-size:.8rem;overflow-wrap:anywhere}
.decision-explanation p{font-size:.9rem}.fix-steps section{margin:10px 0}.fix-steps h4{margin:0 0 3px}
.fix-steps .next-step{border-left:3px solid var(--navy);padding:8px 13px;background:#f5f7f9}
.fix-steps .confidence{border-top:1px solid var(--line);padding-top:9px;font-size:.9rem}
.audit{border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:12px 0;margin-top:24px}
.audit summary{cursor:pointer;color:var(--navy);font-weight:700}
.audit summary:focus-visible{outline:2px solid var(--navy);outline-offset:3px}
.audit-content{padding-top:10px}.audit-content .section{margin:18px 0}
.evidence-facts{margin:8px 0 14px;border-top:1px solid var(--line)}
.evidence-facts .fact{font-size:.94rem}
.action-pair{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:20px;
border-top:1px solid var(--line);margin-top:10px}
.technical{margin:14px 0 25px;border-top:1px solid var(--line);padding-top:11px}
.technical h3,.technical h4{margin:8px 0}.technical .facts{font-size:.89rem}
.footer{color:var(--muted);font-size:.82rem;border-top:1px solid var(--line);margin-top:26px;padding-top:10px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
clip:rect(0,0,0,0);white-space:nowrap;border:0}
@media(max-width:730px){.masthead{padding:13px 0 9px}.brand small{display:block;margin:2px 0 0}
.report,.mast-inner{padding-left:14px;padding-right:14px}.hero{grid-template-columns:1fr;gap:7px}
.metrics,.severity-strip{gap:8px 13px}.fact{grid-template-columns:1fr;gap:2px}
.action-pair{grid-template-columns:1fr;gap:0}.table-scroll table{min-width:570px}
.finding-labels{gap:7px}.finding h3{font-size:1.14rem}}
@page{size:A4;margin:14mm}
@media print{html{font-size:10pt}body{background:white;color:#111}
.report,.mast-inner{max-width:none;margin:0;padding:0}.masthead{padding:0 0 9px}
h1,h2,h3,h4,h5{break-after:avoid}.hero,.fact,.finding-header,.action-pair section{break-inside:avoid}
.table-scroll{overflow:visible}.table-scroll table{min-width:0;table-layout:fixed}
thead{display:table-header-group}tr{break-inside:avoid}th,td{padding:5px;word-break:break-word}
.finding{break-inside:auto;margin:13px 0 20px}.appendix{break-before:page}
.action-pair{gap:12px}.audit::details-content{content-visibility:visible;display:block}.badge{color:#111;background:white;border-left:2px solid #555}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""
    meta = (
        cell("Evidence date", esc(view["as_of"] or "Not available"))
        + cell("Scan status", esc(view["scan_status"] or "Not available"))
        + cell("Evidence mode", esc(evidence_mode))
        + cell("Source validation", esc(source_note))
        + cell("Policy SHA-256", f'<span class="mono">{esc(view["policy_digest"] or "Not available")}</span>')
    )
    return (
        '<!doctype html>\n<html lang="en-GB"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
        "form-action 'none'; object-src 'none'\">"
        '<title>OpenSecGate | Security gate report</title>'
        f'<style>{styles}</style></head><body>'
        '<header class="masthead"><div class="mast-inner">'
        '<div class="brand">OpenSecGate<small>Security assessment</small></div>'
        '<span class="mast-note">Local evidence report</span></div></header>'
        '<main class="report"><div class="intro">'
        '<h1>Security gate report</h1>'
        f'<div class="meta"><span>Evidence date: <b>{esc(view["as_of"] or "Not available")}</b></span>'
        f'<span>Scanner execution: {scanner_success} of 4 successful</span>'
        f'<span>Scan status: {esc(view["scan_status"] or "Not available")}</span></div>'
        '<section class="hero" aria-label="Overall policy decision">'
        f'<div class="hero-decision"><span class="eyebrow">POLICY DECISION</span>{badge(status)}</div>'
        f'<div><h2>{esc(heading)}</h2><p>{esc(_status_text(view))}</p>'
        f'<p class="muted subtext">{esc(evidence_warning)}</p></div></section>'
        f'<div class="metrics"><span class="metric-total">{len(priority)} evaluated '
        f'{"finding" if len(priority) == 1 else "findings"}</span>'
        f'{gate_metrics}</div>{operational_summary}</div>'
        '<section aria-label="Prioritised fix list"><h2>Start here: findings to review</h2>'
        '<p class="subtext">Highest policy priority first. Check the location, follow the proposed action '
        'and rerun the same scan after any reviewed change.</p>'
        f'{findings_html}</section>'
        '<details class="audit"><summary>Technical evidence and decision trace</summary>'
        '<div class="audit-content">'
        '<section class="section"><h2>Issue register</h2>'
        '<p class="subtext">Scanner severity and policy decision are different. '
        'A weighted score is not the probability of exploitation.</p>'
        f'<div class="severity-strip">{severity_html}</div>{priority_html}</section>'
        '<section class="section"><h2>Scanner execution and evidence</h2>'
        f'{reasons}<h3>Scanner execution: {scanner_success} of 4 successful</h3>'
        '<p class="subtext">Execution success counts scanner summaries, not demonstrated vulnerability coverage.</p>'
        f'{scanner_table}{database_html}{intel_html}<dl class="facts">{meta}</dl></section>'
        '<section class="section"><h2>Context completeness</h2>'
        '<p class="subtext">Known, partial, unknown and not applicable describe recorded facts, not '
        'scanner coverage or security. Unknown does not mean safe.</p>'
        f'{context_html}</section>'
        '<section class="section"><h2>Decision trace</h2>'
        f'{audit_html}</section></div></details><footer class="footer">'
        f'<p>{esc(_LIMITATION)}</p><p>Offline report. No scripts, external assets or active links.</p>'
        '</footer></main></body></html>\n'
    )



def render_sarif(report: DecisionReport, scan: CombinedReport | None = None,
                  *, anchors=None) -> str:
    """SARIF 2.1.0; omit missing locations rather than fabricate file/line data.

    SARIF levels reflect gate decisions. Scanner severity and policy decision
    are retained separately in properties. The document alone is not an upload.
    """
    view = _view(report, scan, anchors)
    levels = {"PASS": "note", "WARN": "warning", "BLOCK": "error"}
    rules = {}
    results = []
    for row in view["findings"]:
        source = row["source"]
        rule_id = (
            f"{source['scanner']}:{source['rule_id']}"
            if source is not None
            else f"opensecgate:{row['category']}"
        )
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {
                    "text": "Normalised scanner finding"
                    if source is not None
                    else "Decision category; scanner source details not supplied"
                },
            },
        )
        result = {
            "ruleId": rule_id,
            "level": levels[row["decision"]],
            "message": {"text": (
                row["issue_evidence"]["mechanism"] + " " if source is not None else ""
            ) + " ".join(item["message"] for item in row["reasons"])},
            "properties": {
                "findingId": row["finding_id"],
                "position": row["position"],
                "scannerSeverity": row["severity"],
                "gateDecision": row["decision"],
                "policyScore": row["score"],
                "category": row["category"],
            },
        }
        if source is not None:
            result["properties"]["scanner"] = source["scanner"]
            result["properties"]["issueEvidence"] = row["issue_evidence"]
            if row["native_anchor"] is not None:
                result["properties"]["nativeAnchor"] = row["native_anchor"]
            if source["package_name"] is not None:
                result["properties"]["package"] = source["package_name"]
                result["properties"]["packageVersion"] = source["package_version"]
            if source["file_path"] is not None:
                physical = {"artifactLocation": {"uri": quote(source["file_path"], safe="/-._~")}}
                if source["line_number"] is not None:
                    region = {"startLine": source["line_number"]}
                    if source["column_number"] is not None:
                        region["startColumn"] = source["column_number"]
                    region.update(
                        {
                            sarif: source["metadata"][normal]
                            for normal, sarif in (
                                ("end_line", "endLine"),
                                ("end_column", "endColumn"),
                            )
                            if normal in source["metadata"]
                        }
                    )
                    physical["region"] = region
                elif (row["native_anchor"] is not None
                      and row["native_anchor"]["state"] == AnchorState.PIN):
                    physical["region"] = {"startLine": row["native_anchor"]["line_number"]}
                result["locations"] = [{"physicalLocation": physical}]
        results.append(result)
    order = sorted(rules)
    indexes = {rule_id: index for index, rule_id in enumerate(order)}
    for result in results:
        result["ruleIndex"] = indexes[result["ruleId"]]
    execution_success = view["input_valid"] and view["scan_status"] == "SUCCESS"
    return _json(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": "OpenSecGate", "rules": [rules[key] for key in order]}
                    },
                    "invocations": [
                        {
                            "executionSuccessful": execution_success,
                            **(
                                {
                                    "toolExecutionNotifications": [
                                        {"level": "error", "message": {"text": _status_text(view)}}
                                    ]
                                }
                                if not execution_success
                                else {}
                            ),
                        }
                    ],
                    "results": results,
                    "properties": {
                        "gateDecision": view["decision"],
                        "scanStatus": view["scan_status"],
                        "inputValid": view["input_valid"],
                        "isClean": view["is_clean"],
                        "policyDigest": view["policy_digest"],
                    },
                }
            ],
        }
    )
