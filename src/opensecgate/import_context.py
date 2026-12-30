"""Find static imports in explicitly supplied source files without running project code."""

import ast
import json
import os
import re
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath

from ._bounded_io import read_bounded_bytes
from .dependency_context import _NPM_NAME, _PYPI_NAME, _matches, _pypi_name
from .models import Category, Finding

_MAX_SOURCE_BYTES = 1024 * 1024
_NODE_PARSE = """
const fs = require('node:fs');
const vm = require('node:vm');
const { isBuiltin } = require('node:module');
const mod = new vm.SourceTextModule(fs.readFileSync(0, 'utf8'));
const names = mod.moduleRequests?.map(r => r.specifier) ?? mod.dependencySpecifiers;
process.stdout.write(JSON.stringify(names.filter(n => !isBuiltin(n))));
"""


class ImportStatus(StrEnum):
    IMPORTED = "IMPORTED"
    NO_STATIC_IMPORT = "NO_STATIC_IMPORT"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class ImportContext:
    finding_id: str
    status: ImportStatus
    reason: str
    matched_files: tuple[str, ...] = ()
    incomplete_files: tuple[str, ...] = ()
    matched_sites: tuple[tuple[str, int], ...] = ()

    def to_dict(self) -> dict:
        result = {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "reason": self.reason,
            "matched_files": list(self.matched_files),
            "incomplete_files": list(self.incomplete_files),
        }
        if self.matched_sites:
            result["matched_sites"] = [list(site) for site in self.matched_sites]
        return result


def _python_imports(content):
    for node in ast.walk(ast.parse(content)):
        if isinstance(node, ast.Import):
            yield from (item.name for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module
            yield from (f"{node.module}.{item.name}" for item in node.names if item.name != "*")


def _npm_imports(content, node_executable):
    # SourceTextModule only parses here. No linking, resolution or evaluation occurs.
    content.decode("utf-8")
    # The parser does not need remote-service credentials or project settings.
    allowed = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SYSTEMROOT", "WINDIR")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    parsed = subprocess.run(
        [str(node_executable), "--experimental-vm-modules", "-e", _NODE_PARSE],
        input=content,
        capture_output=True,
        check=True,
        timeout=5,
        env=env,
    )
    specifiers = json.loads(parsed.stdout)
    if not isinstance(specifiers, list) or any(not isinstance(value, str) for value in specifiers):
        raise ValueError("Invalid ECMAScript parser output")
    for specifier in specifiers:
        parts = specifier.split("/")
        package = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
        if _matches(package, _NPM_NAME):
            yield package


def _safe_label(label):
    return (
        isinstance(label, str)
        and bool(label)
        and not any(c in label for c in "\\:")
        and not any(
            ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or 0xD800 <= ord(c) <= 0xDFFF for c in label
        )
        and all(part not in {"", ".", ".."} for part in label.split("/"))
    )


def _read_scope(files, ecosystem, node_executable):
    imports = {}
    incomplete = []
    valid = {}
    for label, file in files.items():
        if _safe_label(label):
            valid[label] = file
        else:
            incomplete.append("[invalid source label]")
    for label, file in sorted(valid.items()):
        supported = (".py",) if ecosystem == "PyPI" else (".mjs", ".js")
        try:
            if not label.endswith(supported):
                raise ValueError("Unsupported source file")
            content = read_bounded_bytes(file, _MAX_SOURCE_BYTES)
            if len(content) > _MAX_SOURCE_BYTES:
                raise ValueError("Source file exceeds size limit")
            parser = (
                _python_imports(content)
                if ecosystem == "PyPI"
                else _npm_imports(content, node_executable)
            )
            imports[label] = set(parser)
        except (
            OSError,
            ValueError,
            TypeError,
            SyntaxError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            incomplete.append(label)
    return imports, tuple(incomplete)


def _native_python_imports(content):
    """Distinguish module imports from ambiguous imported attributes."""
    tree = ast.parse(content)
    definite, possible, dynamic_names = set(), set(), {"__import__", "import_module"}
    sites = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            definite.update(item.name for item in node.names)
            sites.update((item.name, node.lineno) for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            definite.add(node.module)
            sites.add((node.module, node.lineno))
            possible.update(f"{node.module}.{item.name}" for item in node.names
                            if item.name != "*")
            if node.module == "importlib":
                dynamic_names.update(item.asname or item.name for item in node.names
                                     if item.name == "import_module")
    dynamic = any(
        isinstance(node, ast.Call) and (
            isinstance(node.func, ast.Name) and node.func.id in dynamic_names
            or isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"
        ) for node in ast.walk(tree)
    )
    return definite, possible, dynamic, sites


def _native_scope(files, ecosystem, node_executable):
    definite = {}
    possible = {}
    sites = {}
    dynamic = False
    incomplete = []
    for label, file in sorted(files.items(), key=lambda item: str(item[0])):
        if not _safe_label(label):
            incomplete.append("[invalid source label]")
            continue
        try:
            supported = (".py",) if ecosystem == "PyPI" else (".mjs", ".js")
            if not label.endswith(supported):
                raise ValueError("Unsupported source")
            raw = read_bounded_bytes(file, _MAX_SOURCE_BYTES)
            if len(raw) > _MAX_SOURCE_BYTES:
                raise ValueError("Source too large")
            if ecosystem == "PyPI":
                names, maybe, dynamic_here, site_rows = _native_python_imports(raw)
                sites[label] = site_rows
            else:
                names, maybe = set(_npm_imports(raw, node_executable)), set()
                # A possible require/dynamic import is a gap, never a positive.
                # Matching a comment or string merely leaves absence unknown.
                dynamic_here = bool(re.search(rb"\b(?:require|import)\s*\(", raw))
            definite[label] = names
            possible[label] = maybe
            dynamic |= dynamic_here
        except (OSError, ValueError, TypeError, SyntaxError, RecursionError,
                subprocess.SubprocessError):
            incomplete.append(label)
    return definite, possible, dynamic, tuple(incomplete), sites


def _matches_import(target, observed, ecosystem):
    return target == observed or (ecosystem == "PyPI" and observed.startswith(target + "."))


def _overlap(left, right):
    return left == right or left.startswith(right + ".") or right.startswith(left + ".")


def _possible_local_shadow(modules, files):
    roots = {module.split(".")[0] for module in modules}
    # The project may change sys.path. A matching local module/package is
    # uncertainty, not proof that its import resolves locally.
    for label in files:
        if not _safe_label(label):
            continue
        path = PurePosixPath(label)
        if path.suffix == ".py" and (
            path.stem in roots or any(part in roots for part in path.parts[:-1])
        ):
            return True
    return False


def _native_import_result(finding, modules, files, inventory, pypi_modules, observations):
    ecosystem, name, version = (finding.package_ecosystem, finding.package_name,
                                finding.package_version)
    scope = inventory.get(finding.file_path, ()) if isinstance(inventory, Mapping) else ()
    canonical = _pypi_name(name) if ecosystem == "PyPI" else name
    if not isinstance(scope, (set, frozenset)) or any(
        type(row) is not tuple or len(row) != 3 or any(type(v) is not str for v in row)
        for row in scope
    ):
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN, "IMPORT_IDENTITY_UNVERIFIED")
    versions = {v for e, n, v in scope if e == ecosystem and n == canonical}
    if version not in versions:
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN, "IMPORT_IDENTITY_UNVERIFIED")
    if len(versions) != 1:
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN, "IMPORT_VERSION_AMBIGUOUS")
    imported, possible, dynamic, incomplete, sites = observations
    matched = tuple(label for label, names in imported.items()
                    if any(_matches_import(target, observed, ecosystem)
                           for target in modules for observed in names))
    if ecosystem == "PyPI" and matched:
        other_names = {n for e, n, _ in scope if e == ecosystem and n != canonical}
        for other in other_names:
            other_modules = pypi_modules.get(other, ())
            if isinstance(other_modules, (tuple, list)) and any(
                isinstance(candidate, str) and _overlap(target, candidate)
                for target in modules for candidate in other_modules
            ):
                return ImportContext(finding.finding_id, ImportStatus.UNKNOWN,
                                     "IMPORT_MODULE_AMBIGUOUS", (), incomplete)
        if _possible_local_shadow(modules, files):
            return ImportContext(finding.finding_id, ImportStatus.UNKNOWN,
                                 "IMPORT_LOCAL_SHADOW_POSSIBLE", (), incomplete)
    if matched:
        # One first statement per source file bounds report size even when a
        # source repeats the same import thousands of times.
        first_sites = {}
        for label in matched:
            for observed, line in sites.get(label, ()):
                if any(_matches_import(target, observed, ecosystem) for target in modules):
                    first_sites[label] = min(first_sites.get(label, line), line)
        matched_sites = tuple(sorted(first_sites.items()))
        return ImportContext(finding.finding_id, ImportStatus.IMPORTED,
                             "STATIC_IMPORT_FOUND", matched, incomplete, matched_sites)
    if any(_matches_import(target, observed, ecosystem)
           for names in possible.values() for observed in names for target in modules):
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN,
                             "IMPORT_ATTRIBUTE_UNRESOLVED", (), incomplete)
    if dynamic:
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN,
                             "IMPORT_DYNAMIC_UNRESOLVED", (), incomplete)
    if incomplete:
        return ImportContext(finding.finding_id, ImportStatus.UNKNOWN,
                             "INCOMPLETE_SOURCE_SCOPE", (), incomplete)
    return ImportContext(finding.finding_id, ImportStatus.NO_STATIC_IMPORT,
                         "NO_MATCH_IN_SUPPLIED_FILES")


def classify_imports(
    findings: Iterable[Finding],
    *,
    source_groups: Mapping[tuple[str, str], Mapping[str, str | Path]],
    pypi_modules: Mapping[str, tuple[str, ...]] | None = None,
    node_executable: str | Path = "node",
    native_package_inventory: Mapping[str, set[tuple[str, str, str]]] | None = None,
) -> tuple[ImportContext, ...]:
    """Match source imports for each OSV scope to npm packages or mapped PyPI names.

    Map (ecosystem, OSV source path) to repository-relative labels and trusted
    local paths from the same revision. Supply canonical PyPI distribution names
    and their verified import names. A negative is scoped to the supplied files.
    """
    scope_cache = {}
    contexts = []
    for finding in findings:
        if finding.category != Category.DEPENDENCY:
            continue
        identifier = finding.finding_id
        ecosystem = finding.package_ecosystem
        name = finding.package_name
        scope_key = ecosystem, finding.file_path
        files = source_groups.get(scope_key) if isinstance(source_groups, Mapping) else None
        if finding.file_path is None or not files:
            contexts.append(ImportContext(identifier, ImportStatus.UNKNOWN, "NO_SOURCE_SCOPE"))
            continue
        if not isinstance(files, Mapping):
            contexts.append(
                ImportContext(identifier, ImportStatus.UNKNOWN, "INCOMPLETE_SOURCE_SCOPE")
            )
            continue
        if ecosystem == "PyPI" and _matches(name, _PYPI_NAME):
            modules = (
                pypi_modules.get(_pypi_name(name), ()) if isinstance(pypi_modules, Mapping) else ()
            )
            if (
                not isinstance(modules, (tuple, list))
                or not modules
                or not all(
                    isinstance(module, str)
                    and all(part.isidentifier() for part in module.split("."))
                    for module in modules
                )
            ):
                contexts.append(
                    ImportContext(identifier, ImportStatus.UNKNOWN, "NO_IMPORT_MAPPING")
                )
                continue
        elif ecosystem == "npm" and _matches(name, _NPM_NAME):
            modules = (name,)
        else:
            contexts.append(ImportContext(identifier, ImportStatus.UNKNOWN, "UNSUPPORTED_PACKAGE"))
            continue
        if native_package_inventory is not None:
            if scope_key not in scope_cache:
                scope_cache[scope_key] = _native_scope(files, ecosystem, node_executable)
            contexts.append(_native_import_result(
                finding, modules, files, native_package_inventory,
                pypi_modules or {}, scope_cache[scope_key],
            ))
            continue
        if scope_key not in scope_cache:
            scope_cache[scope_key] = _read_scope(files, ecosystem, node_executable)
        imports, incomplete = scope_cache[scope_key]
        matched = tuple(
            label
            for label, names in imports.items()
            if any(
                target == imported or (ecosystem == "PyPI" and imported.startswith(target + "."))
                for target in modules
                for imported in names
            )
        )
        if matched:
            status, reason = ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND"
        elif incomplete:
            status, reason = ImportStatus.UNKNOWN, "INCOMPLETE_SOURCE_SCOPE"
        else:
            status, reason = ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES"
        contexts.append(ImportContext(identifier, status, reason, matched, incomplete))
    return tuple(contexts)
