"""Normalise offline zizmor JSON v1 reports without retaining workflow text."""

import json
import re
from collections import defaultdict
from dataclasses import replace
from pathlib import Path, PurePosixPath

from .._bounded_io import read_bounded_bytes
from ..models import Category, Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus, Severity

MAX_REPORT_BYTES = 32 * 1024 * 1024
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,511}")
_SEVERITY = {
    "Informational": Severity.INFO, "Low": Severity.LOW,
    "Medium": Severity.MEDIUM, "High": Severity.HIGH,
}
_EXIT = {Severity.INFO: 11, Severity.LOW: 12, Severity.MEDIUM: 13, Severity.HIGH: 14}
_MESSAGE = "GitHub Actions security finding. Review the rule and workflow location."


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-JSON number")


def _object(value):
    if not isinstance(value, dict):
        raise TypeError("Expected JSON object")
    return value


def _source_path(value, repository_root):
    if not isinstance(value, str) or not value or any(c in value for c in ("\\", ":", "%")):
        raise ValueError("Invalid source path")
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("Invalid source path")
    path = value[1:] if value.startswith("/") else value.removeprefix("./")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise ValueError("Invalid source path")
    if value.startswith("/"):
        if repository_root is None:
            raise ValueError("Absolute path requires scan root")
        root = PurePosixPath(repository_root)
        if not root.is_absolute() or ".." in root.parts:
            raise ValueError("Invalid scan root")
        path = PurePosixPath(value).relative_to(root).as_posix()
    if path == "." or PurePosixPath(path).suffix not in (".yml", ".yaml"):
        raise ValueError("Expected local YAML input")
    return path


def _point(value):
    value = _object(value)
    row, column = value.get("row"), value.get("column")
    if any(type(n) is not int or n < 0 for n in (row, column)):
        raise ValueError("Invalid zero-based coordinates")
    return row + 1, column + 1


def _location(raw, repository_root):
    symbolic = _object(raw.get("symbolic"))
    key = _object(symbolic.get("key"))
    if set(key) != {"Local"}:
        raise ValueError("Only local inputs are supported")
    path = _source_path(_object(key["Local"]).get("verbatim_path"), repository_root)
    try:
        location = _object(_object(raw.get("concrete")).get("location"))
        start = _point(location.get("start_point"))
        end = _point(location.get("end_point"))
        if end < start:
            raise ValueError("Invalid coordinate range")
    except (ValueError, TypeError):
        return {"file_path": path}, True
    return {
        "file_path": path, "line_number": start[0], "column_number": start[1],
        "metadata": {"end_line": end[0], "end_column": end[1]},
    }, False


def _findings(raw, repository_root):
    raw = _object(raw)
    rule = raw.get("ident")
    if not isinstance(rule, str) or not _RULE.fullmatch(rule):
        raise ValueError("Invalid rule identifier")
    if raw.get("ignored") is not False:
        raise ValueError("Ignored or malformed finding outside report contract")
    incomplete = False
    try:
        severity = _SEVERITY.get(_object(raw.get("determinations")).get("severity"), Severity.UNKNOWN)
    except TypeError:
        severity = Severity.UNKNOWN
    incomplete |= severity == Severity.UNKNOWN
    fields = {
        "scanner": Scanner.ZIZMOR, "category": Category.WORKFLOW,
        "rule_id": rule, "severity": severity, "message": _MESSAGE,
    }
    findings = []
    locations = raw.get("locations")
    if not isinstance(locations, list):
        locations = []
        incomplete = True
    for raw_location in locations:
        try:
            raw_location = _object(raw_location)
            kind = _object(raw_location.get("symbolic")).get("kind")
            if not isinstance(kind, str):
                raise TypeError("Invalid location kind")
            if kind != "Primary":
                continue
            location, invalid = _location(raw_location, repository_root)
            findings.append(Finding(**fields, **location))
            incomplete |= invalid
        except (TypeError, ValueError):
            incomplete = True
            # An unsafe primary location still carries valid rule evidence.
            findings.append(Finding(**fields))
    if not findings:
        findings.append(Finding(**fields))
        incomplete = True
    return findings, incomplete


def _distinguish_occurrences(findings):
    groups = defaultdict(list)
    for finding in findings:
        groups[finding.finding_id].append(finding)
    results = []
    for identity in sorted(groups):
        items = groups[identity]
        if len(items) == 1:
            results.extend(items)
            continue
        items.sort(key=lambda item: (item.severity.value, item.metadata.get("end_line", 0),
                                     item.metadata.get("end_column", 0)))
        results.extend(replace(item, occurrence_index=index)
                       for index, item in enumerate(items, 1))
    return results


def _outcome(findings, diagnostic=None):
    status = ScanStatus.SUCCESS if diagnostic is None else (
        ScanStatus.PARTIAL if findings else ScanStatus.FAILED
    )
    return ScanOutcome(Scanner.ZIZMOR, status, tuple(findings), diagnostic)


def read_zizmor_json(
    report_path: str | Path, *, exit_code: int, repository_root: str | Path | None = None,
) -> ScanOutcome:
    """Read --offline --strict-collection --no-config --format=json-v1 output.

    Normal severity exit codes must be enabled. An empty report with exit 0
    indicates success only for an independently validated scan of local inputs.
    """
    if type(exit_code) is not int:
        return _outcome([], Diagnostic.EXECUTION_FAILED)
    try:
        raw = read_bounded_bytes(report_path, MAX_REPORT_BYTES)
    except (ValueError, OSError, TypeError):
        return _outcome([], Diagnostic.REPORT_UNREADABLE)
    if len(raw) > MAX_REPORT_BYTES:
        return _outcome([], Diagnostic.REPORT_INVALID)
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                            parse_constant=_reject_constant)
        if not isinstance(report, list):
            raise TypeError("Expected a JSON finding array")
    except (ValueError, TypeError, RecursionError):
        return _outcome([], Diagnostic.REPORT_INVALID)
    findings = []
    incomplete = False
    for raw in report:
        try:
            items, invalid = _findings(raw, repository_root)
            findings.extend(items)
            incomplete |= invalid
        except (ValueError, TypeError):
            incomplete = True
    findings = _distinguish_occurrences(findings)
    observed = max((_EXIT.get(item.severity, 0) for item in findings), default=0)
    if (exit_code not in (0, 11, 12, 13, 14)
            or (exit_code == 0 and report)
            or (exit_code != 0 and not report)
            or observed > exit_code
            or (not incomplete and observed != exit_code)):
        return _outcome(findings, Diagnostic.EXECUTION_FAILED)
    if incomplete:
        return _outcome(findings, Diagnostic.INCOMPLETE_REPORT)
    return _outcome(findings)
