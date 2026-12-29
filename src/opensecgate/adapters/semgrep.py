"""Read Semgrep CE SARIF 2.1.0 into the version-1 evidence model."""

import json
import re
from pathlib import Path
from urllib.parse import unquote

from .._bounded_io import read_bounded_bytes
from ..models import Category, Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus, Severity

MAX_REPORT_BYTES = 32 * 1024 * 1024
_LEVELS = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW}
_MESSAGE = "Semgrep code finding. Review the rule and source location."


def _object(value):
    if not isinstance(value, dict):
        raise TypeError("Expected object")
    return value


def _array(value):
    if not isinstance(value, list):
        raise TypeError("Expected array")
    return value


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-JSON number")


def _rule(result, rules, rules_by_id):
    rule_id = result.get("ruleId")
    index = result.get("ruleIndex", -1)
    if type(index) is not int or index < -1 or index >= len(rules):
        raise ValueError("Invalid rule index")
    rule = rules[index] if index >= 0 else {}
    if index < 0:
        rule = rules_by_id.get(rule_id, {})
    if rule_id is None:
        rule_id = rule.get("id")
    if rule and rule.get("id") != rule_id:
        raise ValueError("Conflicting rule identity")
    if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,512}", rule_id):
        raise ValueError("Invalid rule identifier")
    return rule_id, rule


def _relative_uri(value):
    # Semgrep is run from the scan root. Reject URI bases, absolute paths and
    # traversal instead of attempting to access or invent a source location.
    if not isinstance(value, str) or re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("Invalid artifact URI")
    if "?" in value or "#" in value:
        raise ValueError("Unsupported artifact URI")
    path = unquote(value, errors="strict")
    if "%" in path or any(c in path for c in ("?", "#", "\\", ":")):
        raise ValueError("Unsupported artifact URI")
    return path.removeprefix("./")


def _finding(result, rules, rules_by_id):
    result = _object(result)
    rule_id, rule = _rule(result, rules, rules_by_id)
    # Semgrep SARIF reports rule defaults when result.level is omitted.
    level = result.get("level", _object(rule.get("defaultConfiguration", {})).get("level"))
    severity = _LEVELS.get(level, Severity.UNKNOWN) if isinstance(level, str) else Severity.UNKNOWN
    if result.get("kind", "fail") != "fail":
        raise ValueError("Unsupported result kind")
    # Do not copy upstream message text, code snippets, fixes or fingerprints.
    message = _object(result["message"])
    if not isinstance(message.get("text"), str) or not message["text"].strip():
        raise ValueError("Invalid result message")
    locations = _array(result.get("locations", []))
    path = line = column = None
    metadata = {}
    if locations:
        physical = _object(_object(locations[0])["physicalLocation"])
        artifact = _object(physical["artifactLocation"])
        if "uriBaseId" in artifact and artifact["uriBaseId"] != "%SRCROOT%":
            raise ValueError("Unsupported artifact base")
        path = _relative_uri(artifact["uri"])
        region = _object(physical.get("region", {}))
        for key in ("startLine", "startColumn", "endLine", "endColumn"):
            if key in region and (type(region[key]) is not int or region[key] < 1):
                raise ValueError("Invalid location")
        line = region.get("startLine")
        column = region.get("startColumn")
        if "endLine" in region:
            metadata["end_line"] = region["endLine"]
        if "endColumn" in region:
            if "end_line" not in metadata and line is not None:
                metadata["end_line"] = line
            metadata["end_column"] = region["endColumn"]
    return Finding(
        scanner=Scanner.SEMGREP, rule_id=rule_id, category=Category.CODE,
        severity=severity, message=_MESSAGE, file_path=path,
        line_number=line, column_number=column, metadata=metadata,
    )


def _outcome(findings, diagnostic=None):
    status = ScanStatus.SUCCESS if diagnostic is None else (
        ScanStatus.PARTIAL if findings else ScanStatus.FAILED
    )
    return ScanOutcome(Scanner.SEMGREP, status, tuple(findings), diagnostic)


def read_semgrep_sarif(report_path: str | Path, *, exit_code: int) -> ScanOutcome:
    """Read output from `semgrep scan --strict --sarif` without `--error`.

    Callers must supply the actual process exit code. Nonzero exits cannot
    yield success, even if the scanner wrote a syntactically valid report.
    Valid findings from incomplete reports are retained with PARTIAL status.
    """
    if type(exit_code) is not int:
        return _outcome([], Diagnostic.EXECUTION_FAILED)
    try:
        raw = read_bounded_bytes(report_path, MAX_REPORT_BYTES)
    except (OSError, ValueError, TypeError):
        return _outcome([], Diagnostic.REPORT_UNREADABLE)
    if len(raw) > MAX_REPORT_BYTES:
        return _outcome([], Diagnostic.REPORT_INVALID)
    try:
        report = _object(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                                    parse_constant=_reject_constant))
        version = report["version"]
        if version != "2.1.0":
            return _outcome([], Diagnostic.UNSUPPORTED_FORMAT)
        runs = _array(report["runs"])
        if not runs:
            raise ValueError("No scan runs")
    except (ValueError, KeyError, TypeError, RecursionError):
        return _outcome([], Diagnostic.REPORT_INVALID)

    findings = []
    incomplete = False
    for run in runs:
        try:
            run = _object(run)
            driver = _object(_object(run["tool"])["driver"])
            if driver.get("name") not in ("Semgrep", "Semgrep OSS"):
                raise ValueError("Unexpected tool")
            rules = [_object(rule) for rule in _array(driver.get("rules", []))]
            ids = [rule.get("id") for rule in rules]
            if any(not isinstance(rule_id, str) for rule_id in ids) or len(set(ids)) != len(ids):
                raise ValueError("Invalid rule definitions")
            rules_by_id = dict(zip(ids, rules, strict=True))
            # Strict-mode process status is essential: invocations are optional.
            invocations = run.get("invocations", [])
            if not isinstance(invocations, list):
                incomplete = True
                invocations = []
            for invocation in invocations:
                if not isinstance(invocation, dict):
                    incomplete = True
                    continue
                if invocation.get("executionSuccessful") is not True:
                    incomplete = True
                if "exitCode" in invocation and (
                    type(invocation["exitCode"]) is not int or invocation["exitCode"] != 0
                ):
                    incomplete = True
                for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                    notifications = invocation.get(key, [])
                    if not isinstance(notifications, list) or any(
                        not isinstance(notification, dict)
                        # SARIF's default notification level is warning. Only
                        # explicit low-severity levels can avoid incompleteness.
                        or notification.get("level", "warning") not in ("none", "note")
                        for notification in notifications
                    ):
                        incomplete = True
            results = _array(run["results"])
        except (ValueError, KeyError, AttributeError, TypeError):
            incomplete = True
            continue
        for result in results:
            try:
                findings.append(_finding(result, rules, rules_by_id))
            except (ValueError, KeyError, TypeError):
                incomplete = True
    # Identical findings may occur in overlapping scans; keep them all until the
    # combined integration stage defines cross-report deduplication.
    if exit_code != 0:
        return _outcome(findings, Diagnostic.EXECUTION_FAILED)
    if incomplete:
        return _outcome(findings, Diagnostic.INCOMPLETE_REPORT)
    return _outcome(findings)
