"""Identify how a reported package entered a project using saved resolver evidence."""

import json
import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .models import Category, Finding

_MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}")
_NPM_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


class DependencyRole(StrEnum):
    DIRECT = "DIRECT"
    TRANSITIVE = "TRANSITIVE"
    UNKNOWN = "UNKNOWN"


class RoleReason(StrEnum):
    NPM_ROOT_DECLARATION = "NPM_ROOT_DECLARATION"
    NPM_INDIRECT_ENTRY = "NPM_INDIRECT_ENTRY"
    PIP_REQUESTED = "PIP_REQUESTED"
    PIP_RESOLVED = "PIP_RESOLVED"
    MISSING_IDENTITY = "MISSING_IDENTITY"
    MISSING_SOURCE = "MISSING_SOURCE"
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    UNREADABLE_EVIDENCE = "UNREADABLE_EVIDENCE"
    INVALID_EVIDENCE = "INVALID_EVIDENCE"
    UNSUPPORTED_EVIDENCE = "UNSUPPORTED_EVIDENCE"
    PACKAGE_VERSION_NOT_FOUND = "PACKAGE_VERSION_NOT_FOUND"


@dataclass(frozen=True, slots=True)
class DependencyContext:
    finding_id: str
    source_path: str | None
    role: DependencyRole
    reason: RoleReason

    def to_dict(self) -> dict[str, str | None]:
        return {
            "finding_id": self.finding_id,
            "source_path": self.source_path,
            "role": self.role.value,
            "reason": self.reason.value,
        }


class _UnsupportedEvidence(ValueError):
    pass


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate evidence key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-JSON number")


def _matches(value, pattern):
    return isinstance(value, str) and len(value) <= 256 and pattern.fullmatch(value)


def _pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _npm_index(document):
    version = document.get("lockfileVersion")
    if type(version) is not int or version not in (2, 3):
        raise _UnsupportedEvidence
    packages = document["packages"]
    root = packages[""]
    if not isinstance(root, dict):
        raise TypeError("Expected npm root package")
    if "workspaces" in root:
        raise _UnsupportedEvidence
    declared = set()
    for field in _NPM_FIELDS:
        entries = root.get(field, {})
        if not isinstance(entries, dict) or any(
            not _matches(name, _NPM_NAME) or not isinstance(specifier, str) or not specifier
            for name, specifier in entries.items()
        ):
            raise ValueError("Invalid npm declarations")
        declared.update(entries)

    index = {}
    for location, package in packages.items():
        if location == "":
            continue
        if not isinstance(package, dict):
            raise TypeError("Expected npm package")
        if not location.startswith("node_modules/") or package.get("link"):
            raise _UnsupportedEvidence
        slots = location.removeprefix("node_modules/").split("/node_modules/")
        if any(not _matches(slot, _NPM_NAME) for slot in slots):
            raise _UnsupportedEvidence
        # Aliases can use a different installation slot from the package name.
        slot = slots[-1]
        name = package.get("name", slot)
        version = package.get("version")
        if not _matches(name, _NPM_NAME) or not _matches(version, _VERSION):
            raise ValueError("Missing npm package name or version")
        key = name, version
        if len(slots) == 1 and slot in declared:
            index[key] = DependencyRole.DIRECT, RoleReason.NPM_ROOT_DECLARATION
        else:
            index.setdefault(key, (DependencyRole.TRANSITIVE, RoleReason.NPM_INDIRECT_ENTRY))
    return index


def _pip_index(document):
    if document.get("version") != "1":
        raise _UnsupportedEvidence
    entries = document["install"]
    if not isinstance(entries, list):
        raise TypeError("Expected pip installation list")
    index = {}
    seen_names = set()
    for entry in entries:
        metadata = entry["metadata"]
        name, version = metadata["name"], metadata["version"]
        requested = entry["requested"]
        if (
            not _matches(name, _PYPI_NAME)
            or not _matches(version, _VERSION)
            or type(requested) is not bool
        ):
            raise ValueError("Invalid pip package metadata")
        name = _pypi_name(name)
        if name in seen_names:
            raise ValueError("Repeated distribution in one pip resolution")
        seen_names.add(name)
        if requested:
            index[name, version] = DependencyRole.DIRECT, RoleReason.PIP_REQUESTED
        else:
            index[name, version] = DependencyRole.TRANSITIVE, RoleReason.PIP_RESOLVED
    return index


def _read_index(path, parser):
    try:
        path = Path(path)
        if not stat.S_ISREG(path.stat().st_mode):
            return {}, RoleReason.UNREADABLE_EVIDENCE
        with path.open("rb") as stream:
            payload = stream.read(_MAX_EVIDENCE_BYTES + 1)
    except (OSError, ValueError, TypeError):
        return {}, RoleReason.UNREADABLE_EVIDENCE
    if len(payload) > _MAX_EVIDENCE_BYTES:
        return {}, RoleReason.INVALID_EVIDENCE
    try:
        document = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_json_object, parse_constant=_reject_constant
        )
        if not isinstance(document, dict):
            raise TypeError("Expected evidence object")
        return parser(document), None
    except _UnsupportedEvidence:
        return {}, RoleReason.UNSUPPORTED_EVIDENCE
    except (ValueError, TypeError, KeyError, RecursionError):
        return {}, RoleReason.INVALID_EVIDENCE


def classify_dependencies(
    findings: Iterable[Finding],
    *,
    npm_lockfiles: Mapping[str, str | Path] | None = None,
    pip_reports: Mapping[str, str | Path] | None = None,
) -> tuple[DependencyContext, ...]:
    """Classify each dependency finding in order using explicitly paired evidence.

    Map a finding's repository-relative source path to a saved lockfile or pip
    report for the same revision and resolution scope. A pip report must be
    produced from the top-level requirements of that scope. Only mapped local
    paths are opened. A scanner-supplied path is never used as a local path.
    """
    sources = {
        "npm": (npm_lockfiles or {}, _npm_index, _NPM_NAME),
        "PyPI": (pip_reports or {}, _pip_index, _PYPI_NAME),
    }
    indexes = {}
    contexts = []
    for finding in findings:
        if finding.category != Category.DEPENDENCY:
            continue
        ecosystem, name, version = (
            finding.package_ecosystem,
            finding.package_name,
            finding.package_version,
        )
        file_path = finding.file_path
        role = DependencyRole.UNKNOWN
        if ecosystem not in sources:
            reason = (
                RoleReason.MISSING_IDENTITY
                if ecosystem is None
                else RoleReason.UNSUPPORTED_EVIDENCE
            )
        elif file_path is None:
            reason = RoleReason.MISSING_SOURCE
        else:
            paths, parser, name_pattern = sources[ecosystem]
            if not _matches(name, name_pattern) or not _matches(version, _VERSION):
                reason = RoleReason.MISSING_IDENTITY
            elif file_path not in paths:
                reason = RoleReason.MISSING_EVIDENCE
            else:
                key = ecosystem, file_path
                if key not in indexes:
                    indexes[key] = _read_index(paths[file_path], parser)
                index, error = indexes[key]
                lookup = _pypi_name(name) if ecosystem == "PyPI" else name
                role, reason = index.get(
                    (lookup, version),
                    (DependencyRole.UNKNOWN, error or RoleReason.PACKAGE_VERSION_NOT_FOUND),
                )
        contexts.append(DependencyContext(finding.finding_id, file_path, role, reason))
    return tuple(contexts)
