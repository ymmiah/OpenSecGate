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

from .context import EvidenceState
from .decision import Contribution, Decision, DecisionReason, DecisionReport, FindingDecision
from .decision_validation import validate_report_context
from .enrichment import EnrichedReport
from .exploitation_context import Snapshot
from .integration import CombinedReport, ScanSummary, validate_scan
from .models import Category, Diagnostic, Scanner, ScanStatus, Severity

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
        text = f"Raw score {row.raw_score} was limited to the 0–100 scale."
    else:
        _require(reason.code in _REASONS)
        text = _REASONS[reason.code]
    return {"code": reason.code, "message": text}


def _snapshot(value, as_of):
    if value is None:
        return None
    _require(type(value) is Snapshot and type(value.status) is str)
    if value.status in ("AVAILABLE", "FUTURE"):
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


def _finding(row, position, source=None):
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
    return {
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
    }


def _validated_view(report, scan):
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
    rows = [
        _finding(row, position, scan.findings[position] if scan is not None else None)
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
        "findings": rows,
        "reasons": [_reason(reason) for reason in report.reasons],
        "scans": summaries,
        "conflicting_ids": list(report.conflicting_ids),
    }


def _view(report, scan):
    try:
        return _validated_view(report, scan)
    except Exception:  # noqa: BLE001 - never leak malformed input via errors.
        raise ReportValidationError("Report evidence is invalid or inconsistent.") from None


def _json(data):
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def render_json(report: DecisionReport, scan: CombinedReport | None = None) -> str:
    """Return structured, normalised decision and optional source evidence."""
    return _json(_view(report, scan))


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
    return value


def _finding_text(row):
    source = row["source"]
    lines = [
        f"Finding {row['position'] + 1}: {row['decision']} ({row['severity']} scanner severity)",
        f"Category: {row['category']} | Score: {row['score']}/100 | ID: {row['finding_id']}",
    ]
    if source is None:
        lines.append("Paired scanner source details not supplied.")
    else:
        lines.extend(
            [
                f"Scanner: {source['scanner']} | Rule: {source['rule_id']}",
                source["message"],
                f"Location: {_location(source)}",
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
    lines.extend(f"- {item['message']}" for item in row["reasons"])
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


def render_text(report: DecisionReport, scan: CombinedReport | None = None) -> str:
    """A plain British-English report suitable for a terminal or local file."""
    view = _view(report, scan)
    counts = _counts(view)
    lines = [
        "OpenSecGate security gate report",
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
    for row in view["findings"]:
        lines.extend(["", *_finding_text(row)])
    if not view["source_details_included"] and view["findings"]:
        lines.append("Full structured context and source details require paired scanner evidence.")
    lines.extend(["", _LIMITATION])
    return "\n".join(lines) + "\n"


def render_summary(report: DecisionReport, scan: CombinedReport | None = None) -> str:
    """Safe Markdown summary for GitHub; deliberately omits all source-controlled prose."""
    view = _view(report, scan)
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
        lines.append("| Not available | — | Unknown | No validated scanner summary |")
    lines.extend(
        [
            "",
            "### Decision reasons",
            "",
            *(f"- {item['message']}" for item in view["reasons"]),
            "",
            _LIMITATION,
        ]
    )
    return "\n".join(lines) + "\n"


def render_html(report: DecisionReport, scan: CombinedReport | None = None) -> str:
    """Self-contained accessible HTML with no scripts, external resources or active links."""
    view = _view(report, scan)
    counts = _counts(view)
    status = view["decision"]
    # All report-derived text is escaped, including filenames and rule names.
    esc = lambda value: escape(str(value), quote=True)
    scanner_rows = (
        "".join(
            f'<tr><th scope="row">{esc(name)}</th><td>{esc(version)}</td>'
            f"<td>{esc(state)}</td><td>{esc(detail)}</td></tr>"
            for name, version, state, detail in _scanner_lines(view)
        )
        or '<tr><td colspan="4">No validated scanner summaries available.</td></tr>'
    )
    reasons = "".join(f"<li>{esc(item['message'])}</li>" for item in view["reasons"])
    findings = []
    for row in view["findings"]:
        heading, *body = _finding_text(row)
        content = "".join(f"<p>{esc(line)}</p>" for line in body)
        findings.append(
            f'<article><h3 class="{esc(row["decision"].lower())}">'
            f"{esc(heading)}</h3>{content}</article>"
        )
    findings_html = "".join(findings) or "<p>No evaluated findings available.</p>"
    return (
        '<!doctype html>\n<html lang="en-GB"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'\">"
        "<title>OpenSecGate security gate report</title>"
        "<style>body{font:16px/1.55 system-ui,sans-serif;color:#162431;background:#fff;"
        "max-width:960px;margin:auto;padding:24px}h1,h2,h3{line-height:1.25}"
        "h2{border-bottom:1px solid #b7c2ca;padding-bottom:6px}"
        "table{border-collapse:collapse;width:100%}th,td{padding:8px;"
        "border-bottom:1px solid #b7c2ca;text-align:left;overflow-wrap:anywhere}"
        "article{border-bottom:1px solid #b7c2ca;padding:1em 0}article p{margin:.3em 0;"
        "overflow-wrap:anywhere}.pass{color:#17613e}.warn{color:#805600}"
        ".block{color:#a42020}footer{border-top:1px solid #b7c2ca;padding-top:12px}"
        "@media print{body{margin:0;padding:0}article{break-inside:avoid}}</style>"
        "</head><body><main><h1>OpenSecGate security gate report</h1>"
        f'<h2 class="{esc(status.lower())}">Decision: {esc(status)}</h2>'
        f"<p>{esc(_status_text(view))}</p>"
        f"<p>Scan status: {esc(view['scan_status'] or 'Not available')}</p>"
        f"<p>Evaluated findings: {len(view['findings'])} "
        f"(PASS {counts['PASS']}, WARN {counts['WARN']}, BLOCK {counts['BLOCK']})</p>"
        f"<p>Policy SHA-256: {esc(view['policy_digest'] or 'Not available')}</p>"
        f"<p>Evidence date: {esc(view['as_of'] or 'Not available')}</p>"
        f"<h2>Decision reasons</h2><ul>{reasons}</ul>"
        '<h2>Scanner status</h2><table><thead><tr><th scope="col">Scanner</th>'
        '<th scope="col">Version</th><th scope="col">Status</th>'
        '<th scope="col">Diagnostic</th></tr></thead>'
        f"<tbody>{scanner_rows}</tbody></table><h2>Findings</h2>{findings_html}"
        f"</main><footer><p>{esc(_LIMITATION)}</p></footer></body></html>\n"
    )


def render_sarif(report: DecisionReport, scan: CombinedReport | None = None) -> str:
    """SARIF 2.1.0; omit missing locations rather than fabricate file/line data.

    SARIF levels reflect gate decisions. Scanner severity and policy decision
    are retained separately in properties. The document alone is not an upload.
    """
    view = _view(report, scan)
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
            "message": {"text": " ".join(item["message"] for item in row["reasons"])},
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
