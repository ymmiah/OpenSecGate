"""Find static imports in explicitly supplied source files without running project code."""

import ast
import json
import os
import subprocess
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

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

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "status": self.status.value,
            "reason": self.reason,
            "matched_files": list(self.matched_files),
            "incomplete_files": list(self.incomplete_files),
        }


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


def classify_imports(
    findings: Iterable[Finding],
    *,
    source_groups: Mapping[tuple[str, str], Mapping[str, str | Path]],
    pypi_modules: Mapping[str, tuple[str, ...]] | None = None,
    node_executable: str | Path = "node",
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
