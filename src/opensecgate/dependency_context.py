"""Classify dependency relationships and installation scope from resolver evidence."""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from ._bounded_io import read_bounded_bytes
from .models import Category, Finding

_MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}")
_NPM_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_RUNTIME_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
_MAX_NPM_NESTING = 128


class DependencyRole(StrEnum):
    DIRECT = "DIRECT"
    TRANSITIVE = "TRANSITIVE"
    UNKNOWN = "UNKNOWN"


class RoleReason(StrEnum):
    NPM_ROOT_DECLARATION = "NPM_ROOT_DECLARATION"
    NPM_INDIRECT_ENTRY = "NPM_INDIRECT_ENTRY"
    PIP_REQUESTED = "PIP_REQUESTED"
    PIP_RESOLVED = "PIP_RESOLVED"
    PIP_PROJECT_DECLARATION = "PIP_PROJECT_DECLARATION"
    CONFLICTING_PROJECT_EVIDENCE = "CONFLICTING_PROJECT_EVIDENCE"
    MISSING_IDENTITY = "MISSING_IDENTITY"
    MISSING_SOURCE = "MISSING_SOURCE"
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    UNREADABLE_EVIDENCE = "UNREADABLE_EVIDENCE"
    INVALID_EVIDENCE = "INVALID_EVIDENCE"
    UNSUPPORTED_EVIDENCE = "UNSUPPORTED_EVIDENCE"
    PACKAGE_VERSION_NOT_FOUND = "PACKAGE_VERSION_NOT_FOUND"


class DependencyScope(StrEnum):
    PRODUCTION = "PRODUCTION"
    DEVELOPMENT = "DEVELOPMENT"
    UNKNOWN = "UNKNOWN"


class ScopeReason(StrEnum):
    NPM_PRODUCTION_ENTRY = "NPM_PRODUCTION_ENTRY"
    NPM_DEVELOPMENT_ONLY = "NPM_DEVELOPMENT_ONLY"
    PIP_PRODUCTION_REPORT = "PIP_PRODUCTION_REPORT"
    PIP_PROJECT_RUNTIME_DECLARATION = "PIP_PROJECT_RUNTIME_DECLARATION"
    PIP_DEVELOPMENT_ONLY = "PIP_DEVELOPMENT_ONLY"
    PIP_ENVIRONMENT_MISMATCH = "PIP_ENVIRONMENT_MISMATCH"


@dataclass(frozen=True, slots=True, kw_only=True)
class PipScopeReports:
    """Resolution reports from the same project revision and target environment."""

    production: str | Path | None = None
    development: str | Path | None = None


@dataclass(frozen=True, slots=True)
class DependencyScopeContext:
    finding_id: str
    source_path: str | None
    scope: DependencyScope
    reason: ScopeReason | RoleReason

    def to_dict(self) -> dict[str, str | None]:
        return {
            "finding_id": self.finding_id,
            "source_path": self.source_path,
            "scope": self.scope.value,
            "reason": self.reason.value,
        }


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


def _npm_declarations(package, fields):
    declared = set()
    for field in fields:
        entries = package.get(field, {})
        if not isinstance(entries, dict) or any(
            not _matches(name, _NPM_NAME) or not isinstance(specifier, str) or not specifier
            for name, specifier in entries.items()
        ):
            raise ValueError("Invalid npm declarations")
        declared.update(entries)
    return declared


def _npm_packages(document):
    version = document.get("lockfileVersion")
    if type(version) is not int or version not in (2, 3):
        raise _UnsupportedEvidence
    packages = document["packages"]
    root = packages[""]
    if not isinstance(root, dict):
        raise TypeError("Expected npm root package")
    if "workspaces" in root:
        raise _UnsupportedEvidence
    declared = _npm_declarations(root, _NPM_FIELDS)

    for location, package in packages.items():
        if location == "":
            continue
        if not isinstance(package, dict):
            raise TypeError("Expected npm package")
        link = package.get("link", False)
        if type(link) is not bool:
            raise ValueError("Invalid npm link flag")
        if not location.startswith("node_modules/") or link:
            raise _UnsupportedEvidence
        slots = location.removeprefix("node_modules/").split("/node_modules/")
        if len(slots) > _MAX_NPM_NESTING or any(not _matches(slot, _NPM_NAME) for slot in slots):
            raise _UnsupportedEvidence
        # Aliases can use a different installation slot from the package name.
        slot = slots[-1]
        name = package.get("name", slot)
        version = package.get("version")
        if not _matches(name, _NPM_NAME) or not _matches(version, _VERSION):
            raise ValueError("Missing npm package name or version")
        yield location, (name, version), len(slots) == 1 and slot in declared, package


def _npm_index(document):
    index = {}
    for _location, key, direct, _package in _npm_packages(document):
        if direct:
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
        payload = read_bounded_bytes(path, _MAX_EVIDENCE_BYTES)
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


def _nearest_npm_slot(location, name, slots):
    """Return an installed slot, not a reachability or deployment conclusion."""
    parent = location
    # npm hoists dependencies, so an edge may refer to the declaring
    # package's child slot, an ancestor slot, or the lockfile's root slot.
    # Bound the lexical walk using the same nesting limit as the index.
    for _ in range(_MAX_NPM_NESTING + 1):
        candidate = f"{parent}/node_modules/{name}" if parent else f"node_modules/{name}"
        if candidate in slots:
            return candidate
        if not parent:
            return None
        parent = parent.rpartition("/node_modules/")[0]
    raise _UnsupportedEvidence


def _npm_scope_index(document):
    index = {}
    declarations = {}
    dev_slots = {}
    for location, key, _direct, package in _npm_packages(document):
        dev = package.get("dev", False)
        dev_optional = package.get("devOptional", False)
        if type(dev) is not bool or type(dev_optional) is not bool or (dev and dev_optional):
            raise ValueError("Invalid npm scope flags")
        dependencies = _npm_declarations(package, _NPM_RUNTIME_FIELDS)
        dev_slots[location] = dev
        if not dev:
            declarations[location] = dependencies
        if dev:
            index.setdefault(key, (DependencyScope.DEVELOPMENT, ScopeReason.NPM_DEVELOPMENT_ONLY))
        else:
            index[key] = DependencyScope.PRODUCTION, ScopeReason.NPM_PRODUCTION_ENTRY
    # A declared runtime edge to a matching development-only slot contradicts
    # the lockfile's scope flags. Never use contradictory evidence as a discount.
    declarations[""] = _npm_declarations(document["packages"][""], _NPM_RUNTIME_FIELDS)
    for location, names in declarations.items():
        for name in names:
            slot = _nearest_npm_slot(location, name, dev_slots)
            if slot is not None and dev_slots[slot]:
                raise ValueError("Contradictory npm scope declarations")
    return index


def _pip_scope_report(document):
    index = _pip_index(document)
    environment = document["environment"]
    marker_fields = {
        "implementation_name",
        "implementation_version",
        "os_name",
        "platform_machine",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_full_version",
        "platform_python_implementation",
        "python_version",
        "sys_platform",
    }
    if not isinstance(environment, dict) or not marker_fields <= environment.keys():
        raise ValueError("Missing pip target environment")
    if any(not isinstance(value, str) for value in environment.values()):
        raise ValueError("Invalid pip target environment")
    essential_markers = {
        "implementation_name",
        "implementation_version",
        "os_name",
        "platform_python_implementation",
        "python_full_version",
        "python_version",
        "sys_platform",
    }
    if any(not environment[key].strip() for key in essential_markers):
        raise ValueError("Missing essential pip target marker")
    if not re.fullmatch(r"[0-9]+\.[0-9]+", environment["python_version"]):
        raise ValueError("Invalid pip Python version")
    pip_version = document.get("pip_version")
    if not _matches(pip_version, _VERSION) or not pip_version[0].isdigit():
        raise ValueError("Invalid pip resolver version")
    return index, environment, pip_version


def _pip_scope_index(reports):
    if type(reports) is not PipScopeReports:
        return {}, RoleReason.INVALID_EVIDENCE
    if reports.production is None:
        return {}, RoleReason.MISSING_EVIDENCE
    production, error = _read_index(reports.production, _pip_scope_report)
    if error:
        return {}, error
    production_packages, environment, pip_version = production
    # Short and full Python versions in the same production report must
    # describe the same interpreter. If the development report is comparable,
    # it has the exact same environment; mismatches never justify a discount.
    full_python_version = environment["python_full_version"]
    short_match = re.match(r"([0-9]+\.[0-9]+)(?:\.|$)", full_python_version)
    if short_match is None or short_match.group(1) != environment["python_version"]:
        return {}, RoleReason.INVALID_EVIDENCE
    index = dict.fromkeys(
        production_packages, (DependencyScope.PRODUCTION, ScopeReason.PIP_PRODUCTION_REPORT)
    )
    if reports.development is None:
        return index, RoleReason.MISSING_EVIDENCE
    development, error = _read_index(reports.development, _pip_scope_report)
    if error:
        return index, error
    development_packages, development_environment, development_pip_version = development
    if environment != development_environment or pip_version != development_pip_version:
        return index, ScopeReason.PIP_ENVIRONMENT_MISMATCH
    for key in development_packages:
        index.setdefault(key, (DependencyScope.DEVELOPMENT, ScopeReason.PIP_DEVELOPMENT_ONLY))
    return index, None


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
        "npm": (npm_lockfiles or {}, lambda path: _read_index(path, _npm_index), _NPM_NAME),
        "PyPI": (pip_reports or {}, lambda path: _read_index(path, _pip_index), _PYPI_NAME),
    }
    return _classify(findings, sources, DependencyRole.UNKNOWN, DependencyContext)


def classify_dependency_scopes(
    findings: Iterable[Finding],
    *,
    npm_lockfiles: Mapping[str, str | Path] | None = None,
    pip_reports: Mapping[str, PipScopeReports] | None = None,
) -> tuple[DependencyScopeContext, ...]:
    """Classify resolved package versions using explicitly paired source evidence.

    Provide complete pip resolutions for the production and development inputs
    for the same revision, environment, resolver version and configuration.
    Development-only classification needs a valid production resolution even
    if empty, and npm scope flags must agree with visible runtime declarations.
    """
    sources = {
        "npm": (npm_lockfiles or {}, lambda path: _read_index(path, _npm_scope_index), _NPM_NAME),
        "PyPI": (pip_reports or {}, _pip_scope_index, _PYPI_NAME),
    }
    return _classify(findings, sources, DependencyScope.UNKNOWN, DependencyScopeContext)


def _classify(findings, sources, unknown, context_type):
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
        classification = unknown
        if ecosystem not in sources:
            reason = (
                RoleReason.MISSING_IDENTITY
                if ecosystem is None
                else RoleReason.UNSUPPORTED_EVIDENCE
            )
        elif file_path is None:
            reason = RoleReason.MISSING_SOURCE
        else:
            evidence, load_index, name_pattern = sources[ecosystem]
            if not _matches(name, name_pattern) or not _matches(version, _VERSION):
                reason = RoleReason.MISSING_IDENTITY
            elif not isinstance(evidence, Mapping):
                reason = RoleReason.INVALID_EVIDENCE
            elif file_path not in evidence:
                reason = RoleReason.MISSING_EVIDENCE
            else:
                key = ecosystem, file_path
                if key not in indexes:
                    indexes[key] = load_index(evidence[file_path])
                index, error = indexes[key]
                lookup = _pypi_name(name) if ecosystem == "PyPI" else name
                classification, reason = index.get(
                    (lookup, version),
                    (unknown, error or RoleReason.PACKAGE_VERSION_NOT_FOUND),
                )
        contexts.append(context_type(finding.finding_id, file_path, classification, reason))
    return tuple(contexts)
