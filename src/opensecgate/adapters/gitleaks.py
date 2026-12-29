"""Normalise redacted Gitleaks directory-scan JSON into v1 secret findings."""

import json
import re
from collections import defaultdict
from dataclasses import replace
from pathlib import Path, PurePosixPath

from .._bounded_io import read_bounded_bytes
from ..models import Category, Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus, Severity

MAX_REPORT_BYTES = 32 * 1024 * 1024
FINDING_EXIT_CODE = 23
_RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,511}")
_MESSAGE = "Potential secret detected."


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-JSON number")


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
        relative = PurePosixPath(value).relative_to(root).as_posix()
        if relative == ".":
            raise ValueError("Source must be a file")
        return relative
    return path


def _location(raw):
    for name in ("StartLine", "StartColumn", "EndLine", "EndColumn"):
        if name in raw and (type(raw[name]) is not int or raw[name] < 1):
            raise ValueError("Invalid source coordinates")
    line = raw.get("StartLine")
    column = raw.get("StartColumn")
    metadata = {}
    if "EndLine" in raw:
        metadata["end_line"] = raw["EndLine"]
    if "EndColumn" in raw:
        metadata["end_column"] = raw["EndColumn"]
    return line, column, metadata


def _finding(raw, repository_root):
    if not isinstance(raw, dict):
        raise TypeError("Expected finding record")
    rule = raw.get("RuleID")
    if not isinstance(rule, str) or not _RULE.fullmatch(rule):
        raise ValueError("Invalid rule identifier")

    # The supported command uses --redact=100. Reject any supplied raw secret
    # or match, even if it appears to be synthetic. Never echo the raw value.
    for key in ("Secret", "Match"):
        if key in raw and raw[key] != "REDACTED":
            raise ValueError("Report is not fully redacted")
    if raw.get("Commit") not in (None, ""):
        raise ValueError("Git-history reports are outside directory scan scope")

    # Keep valid rule evidence even if a location is malformed or unsafe.
    incomplete = False
    try:
        if raw.get("SymlinkFile") not in (None, ""):
            raise ValueError("Symlink source not verified")
        path = _source_path(raw.get("File"), repository_root)
    except (ValueError, TypeError):
        path = None
        incomplete = True

    fields = {
        "scanner": Scanner.GITLEAKS, "category": Category.SECRET, "rule_id": rule,
        "severity": Severity.UNKNOWN, "message": _MESSAGE, "file_path": path,
    }
    if path is not None:
        try:
            line, column, metadata = _location(raw)
            return Finding(**fields, line_number=line, column_number=column,
                           metadata=metadata), incomplete
        except (ValueError, TypeError):
            incomplete = True
    return Finding(**fields), incomplete


def _distinguish_occurrences(findings):
    # Version-1 identity intentionally excludes secrets, fingerprints and end
    # coordinates. Preserve colliding occurrences using safe deterministic
    # ordinal indices; identical safe evidence remains separate by multiplicity.
    groups = defaultdict(list)
    for finding in findings:
        groups[finding.finding_id].append(finding)
    results = []
    for identity in sorted(groups):
        items = groups[identity]
        if len(items) == 1:
            results.extend(items)
            continue
        items.sort(key=lambda item: (item.metadata.get("end_line", 0),
                                     item.metadata.get("end_column", 0)))
        results.extend(replace(item, occurrence_index=index)
                       for index, item in enumerate(items, 1))
    return results


def _outcome(findings, diagnostic=None):
    status = ScanStatus.SUCCESS if diagnostic is None else (
        ScanStatus.PARTIAL if findings else ScanStatus.FAILED
    )
    return ScanOutcome(Scanner.GITLEAKS, status, tuple(findings), diagnostic)


def read_gitleaks_json(
    report_path: str | Path, *, exit_code: int, repository_root: str | Path | None = None,
) -> ScanOutcome:
    """Read JSON from Gitleaks dir with --redact=100 --exit-code=23.

    Exit 23 means findings; exit 0 means the supported scan found none.
    Supply the original absolute POSIX scan root for absolute source paths.
    A malformed, incomplete or failed report cannot return clean success.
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
            finding, invalid = _finding(raw, repository_root)
            findings.append(finding)
            incomplete |= invalid
        except (ValueError, TypeError):
            incomplete = True
    findings = _distinguish_occurrences(findings)
    if (exit_code not in (0, FINDING_EXIT_CODE)
            or (exit_code == FINDING_EXIT_CODE and not report)
            or (exit_code == 0 and report)):
        return _outcome(findings, Diagnostic.EXECUTION_FAILED)
    if incomplete:
        return _outcome(findings, Diagnostic.INCOMPLETE_REPORT)
    return _outcome(findings)
