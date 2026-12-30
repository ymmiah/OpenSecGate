"""Bounded, read-only dependency chains from the native scan snapshot.

A path describes declared lockfile relationships, not deployed or executed code.
No package resolver or dependency installation is run.
"""
import json
from collections import deque
from dataclasses import asdict, dataclass

from ._bounded_io import read_bounded_bytes
from .dependency_context import (
    _NPM_NAME,
    _PYPI_NAME,
    _VERSION,
    _json_object,
    _matches,
    _nearest_npm_slot,
    _npm_declarations,
    _npm_packages,
    _pypi_name,
    _reject_constant,
)
from .models import Scanner

_MAX_BYTES = 1_000_000
_MAX_NODES = 4096
_MAX_EDGES = 16384
_MAX_CHAIN = 16


@dataclass(frozen=True, slots=True)
class DependencyStep:
    name: str
    version: str


@dataclass(frozen=True, slots=True)
class DependencyPath:
    finding_id: str
    evidence: str
    steps: tuple[DependencyStep, ...]

    def to_dict(self):
        return asdict(self)


def _npm_path(path, finding):
    raw = read_bounded_bytes(path, _MAX_BYTES)
    if len(raw) > _MAX_BYTES:
        return None
    doc = json.loads(raw, object_pairs_hook=_json_object, parse_constant=_reject_constant)
    if type(doc) is not dict or type(doc.get("packages")) is not dict:
        return None
    if len(doc["packages"]) > _MAX_NODES:
        return None
    slots = {}
    declarations = {}
    for location, key, _direct, package in _npm_packages(doc):
        # Ambiguous aliases and workspaces are not inferred.
        if location.rsplit("/node_modules/", 1)[-1].removeprefix("node_modules/") != key[0]:
            return None
        slots[location] = DependencyStep(*key)
        declarations[location] = _npm_declarations(package, ("dependencies", "optionalDependencies"))
    declarations[""] = _npm_declarations(
        doc["packages"][""], ("dependencies", "optionalDependencies", "devDependencies")
    )
    if sum(map(len, declarations.values())) > _MAX_EDGES:
        return None
    queue = deque([("", ())])
    visited = {""}
    while queue:
        parent, chain = queue.popleft()
        if len(chain) >= _MAX_CHAIN:
            continue
        for name in sorted(declarations[parent]):
            child = _nearest_npm_slot(parent, name, slots)
            if child is None or child in visited:
                continue
            visited.add(child)
            step = slots[child]
            next_chain = (*chain, step)
            if (step.name, step.version) == (finding.package_name, finding.package_version):
                return DependencyPath(finding.finding_id, "NPM_DECLARED_LOCKFILE_PATH", next_chain)
            queue.append((child, next_chain))
    return None


def observe_dependency_path(finding, root, snapshot):
    if finding.scanner != Scanner.OSV or not finding.file_path or not finding.package_name:
        return None
    try:
        identity = (finding.package_name, finding.package_version)
        if finding.package_ecosystem == "PyPI":
            key = (_pypi_name(identity[0]), identity[1])
            if key in snapshot.python_runtime.get(finding.file_path, ()):
                return DependencyPath(finding.finding_id, "PYPI_DECLARED_RUNTIME_DIRECT",
                                      (DependencyStep(*identity),))
        if finding.package_ecosystem == "npm" and finding.file_path.split("/")[-1] == "package-lock.json":
            return _npm_path(root / finding.file_path, finding)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None
    return None


def validate_dependency_path(fact, finding):
    if (type(fact) is not DependencyPath or fact.finding_id != finding.finding_id
            or finding.scanner != Scanner.OSV or type(fact.steps) is not tuple
            or not 1 <= len(fact.steps) <= _MAX_CHAIN):
        raise ValueError("Invalid dependency path evidence")
    if fact.evidence == "NPM_DECLARED_LOCKFILE_PATH":
        valid = (finding.package_ecosystem == "npm" and finding.file_path is not None
                 and finding.file_path.split("/")[-1] == "package-lock.json")
        pattern = _NPM_NAME
    elif fact.evidence == "PYPI_DECLARED_RUNTIME_DIRECT":
        valid = finding.package_ecosystem == "PyPI" and len(fact.steps) == 1
        pattern = _PYPI_NAME
    else:
        raise ValueError("Invalid dependency path evidence")
    if not valid or any(type(row) is not DependencyStep
                        or not _matches(row.name, pattern) or not _matches(row.version, _VERSION)
                        for row in fact.steps):
        raise ValueError("Invalid dependency path evidence")
    if (fact.steps[-1].name, fact.steps[-1].version) != (finding.package_name, finding.package_version):
        raise ValueError("Unpaired dependency path evidence")

