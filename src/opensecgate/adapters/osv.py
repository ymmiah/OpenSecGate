"""Normalise OSV-Scanner 2.x source JSON into v1 dependency findings."""

import json
import re
from pathlib import Path, PurePosixPath

from .._bounded_io import read_bounded_bytes
from ..models import Category, Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus, Severity

MAX_REPORT_BYTES = 32 * 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,511}")
_PACKAGE_NAMES = {
    "PyPI": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}"),
    "npm": re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*"),
}
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}")
_MESSAGE = "OSV-Scanner dependency vulnerability. Review the advisory and affected package."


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


def _identifier(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("Invalid advisory identifier")
    return value


def _ids(value):
    return {_identifier(item) for item in _array(value)}


def _score(value):
    # OSV computes max_severity from advisory vectors. Unavailable scores
    # and the upstream NONE rating remain UNKNOWN in the v1 schema.
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", value):
        return Severity.UNKNOWN
    score = float(value)
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.UNKNOWN


def _source_path(value, repository_root):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or any(c in value for c in ("\\", ":", "%")):
        raise ValueError("Unsupported source path")
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("Invalid source path")
    # Validate before PurePosixPath can discard ambiguous segments.
    path = value[1:] if value.startswith("/") else value.removeprefix("./")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise ValueError("Invalid source path")
    if value.startswith("/"):
        if repository_root is None:
            raise ValueError("Absolute path requires scan root")
        root = PurePosixPath(repository_root)
        if not root.is_absolute() or ".." in root.parts:
            raise ValueError("Invalid scan root")
        # Pure lexical normalisation; never resolve or read scanner-referenced files.
        relative = PurePosixPath(value).relative_to(root).as_posix()
        if relative == ".":
            raise ValueError("Source must be relative to the scan root")
        return relative
    return path


def _identity(package):
    info = _object(package["package"])
    ecosystem, name, version = info["ecosystem"], info["name"], info["version"]
    if not isinstance(ecosystem, str) or ecosystem not in _PACKAGE_NAMES:
        raise ValueError("Unsupported package ecosystem")
    if (not isinstance(name, str) or len(name) > 256
            or not _PACKAGE_NAMES[ecosystem].fullmatch(name)):
        raise ValueError("Invalid package name")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("Invalid package version")
    return ecosystem, name, version


def _make_finding(identity, path, members, aliases, severity):
    ecosystem, name, version = identity
    # Choose the lexically first original advisory ID, independent of report order.
    return Finding(
        scanner=Scanner.OSV, category=Category.DEPENDENCY, rule_id=min(members),
        severity=severity, message=_MESSAGE, file_path=path,
        package_ecosystem=ecosystem, package_name=name, package_version=version,
        vulnerability_ids=tuple(sorted(members | aliases)),
    )


def _package_findings(package, path):
    package = _object(package)
    identity = _identity(package)
    advisories = {}
    incomplete = False
    for raw in _array(package.get("vulnerabilities", [])):
        try:
            raw = _object(raw)
            advisory = _identifier(raw["id"])
            aliases = _ids(raw.get("aliases", []))
            if advisory in advisories:
                incomplete = True
            advisories.setdefault(advisory, set()).update(aliases)
        except (ValueError, TypeError, KeyError):
            incomplete = True

    # OSV 2.8.1 associates each advisory record with a group of equivalent IDs.
    # A group produces one finding; all IDs and aliases remain available for KEV.
    findings = []
    covered = set()
    covered_aliases = set()
    groups = package.get("groups", [])
    if not isinstance(groups, list):
        incomplete = True
        groups = []
    for raw in groups:
        try:
            raw = _object(raw)
            members = _ids(raw["ids"])
            if not members or not members <= advisories.keys() or members & covered:
                raise ValueError("Inconsistent advisory group")
            aliases = _ids(raw.get("aliases", []))
            for member in members:
                aliases.update(advisories[member])
            if (members | aliases) & covered_aliases:
                raise ValueError("Overlapping advisory aliases")
            findings.append(_make_finding(identity, path, members, aliases,
                                          _score(raw.get("max_severity"))))
            covered.update(members)
            covered_aliases.update(members | aliases)
        except (ValueError, TypeError, KeyError):
            incomplete = True

    # Recover every ungrouped advisory, but an inconsistent report cannot pass cleanly.
    for advisory in sorted(advisories.keys() - covered):
        incomplete = True
        findings.append(_make_finding(identity, path, {advisory}, advisories[advisory],
                                      Severity.UNKNOWN))
    # Licence or deprecated-package results are outside the vulnerability adapter.
    if package.get("license_violations") or _object(package["package"]).get("deprecated"):
        incomplete = True
    return findings, incomplete


def _outcome(findings, diagnostic=None):
    status = ScanStatus.SUCCESS if diagnostic is None else (
        ScanStatus.PARTIAL if findings else ScanStatus.FAILED
    )
    return ScanOutcome(Scanner.OSV, status, tuple(findings), diagnostic)


def read_osv_json(
    report_path: str | Path, *, exit_code: int, repository_root: str | Path | None = None,
) -> ScanOutcome:
    """Read a source vulnerability scan, with the actual OSV process exit code.

    Supply the original absolute POSIX scan root when reports contain absolute
    source paths. OSV exit 1 indicates vulnerabilities; other nonzero codes
    indicate failed execution. Recoverable findings are retained on failure.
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
        if "image_metadata" in report or "runs" in report:
            return _outcome([], Diagnostic.UNSUPPORTED_FORMAT)
        config = _object(report["experimental_config"])
        licenses = _object(config.get("licenses", {}))
        results = _array(report["results"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return _outcome([], Diagnostic.REPORT_INVALID)

    findings = []
    summary = licenses.get("summary", False)
    allowlist = licenses.get("allowlist")
    invalid_license_metadata = type(summary) is not bool or (
        allowlist is not None and (
            not isinstance(allowlist, list)
            or any(type(item) is not str or not item.strip() for item in allowlist)
        )
    )
    # A falsey value of the wrong type is not evidence that license mode
    # was disabled. Keep safe vulnerability findings but mark incompleteness.
    incomplete = invalid_license_metadata or bool(
        report.get("experimental_generic_findings") or report.get("license_summary")
        or summary or allowlist
    )
    for source in results:
        try:
            source = _object(source)
            info = _object(source["source"])
            if info.get("type") not in ("lockfile", "unknown"):
                raise ValueError("Unsupported source type")
            packages = _array(source["packages"])
        except (ValueError, KeyError, TypeError):
            incomplete = True
            continue
        try:
            path = _source_path(info.get("path"), repository_root)
        except (ValueError, TypeError):
            # Preserve known dependencies without exposing an unsafe location.
            path = None
            incomplete = True
        for package in packages:
            try:
                recovered, invalid = _package_findings(package, path)
                findings.extend(recovered)
                incomplete |= invalid
            except (ValueError, KeyError, TypeError):
                incomplete = True

    if exit_code not in (0, 1) or (exit_code == 1 and not findings):
        return _outcome(findings, Diagnostic.EXECUTION_FAILED)
    if incomplete:
        return _outcome(findings, Diagnostic.INCOMPLETE_REPORT)
    return _outcome(findings)
