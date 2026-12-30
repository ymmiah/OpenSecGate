"""Bounded, explicit Stage 5 evidence input; no automatic discovery or code execution."""

import hashlib
import json
import re
import stat
from datetime import date
from pathlib import Path

from ._bounded_io import read_bounded_bytes
from .dependency_context import PipScopeReports
from .enrichment import ContextInputs
from .integration import ReportInput
from .models import Scanner
from .secret_context import SecretLocationRules

_MAX_CONFIG = 256 * 1024
_MAX_REPORT = 64 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class InputError(ValueError):
    """Invalid CLI input; messages deliberately do not include supplied values."""


def _require(ok):
    if not ok:
        raise InputError("Invalid or unavailable input evidence")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _reject_constant(_value):
    raise InputError("Invalid numeric value")


def _bounded_structure(item, depth=0):
    _require(depth <= 12)
    size = 1
    if type(item) is dict:
        for key, value in item.items():
            _require(type(key) is str and len(key) <= 512)
            size += _bounded_structure(value, depth + 1)
    elif type(item) is list:
        for value in item:
            size += _bounded_structure(value, depth + 1)
    elif type(item) is str:
        _require(len(item) <= 4096)
    else:
        _require(item is None or type(item) in (int, bool))
    _require(size <= 10000)
    return size


def safe_path(path: str | Path, *, kind: str = "file", missing=False) -> Path:
    """Reject symlink ancestors, special files and ambiguous traversal."""
    path = Path(path).absolute()
    try:
        _require(".." not in path.parts)
        for index, _part in enumerate(path.parts[1:], start=2):
            candidate = Path(*path.parts[:index])
            try:
                info = candidate.lstat()
            except FileNotFoundError:
                _require(missing)
                return path
            _require(not stat.S_ISLNK(info.st_mode))
            if index != len(path.parts):
                _require(stat.S_ISDIR(info.st_mode))
            else:
                _require(
                    stat.S_ISREG(info.st_mode) if kind == "file" else stat.S_ISDIR(info.st_mode)
                )
    except (OSError, TypeError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("Invalid or unavailable input evidence") from None
    return path


def _label(label):
    _require(
        type(label) is str
        and 0 < len(label) <= 512
        and not any(c in label for c in "\\:")
        and not any(
            ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or 0xD800 <= ord(c) <= 0xDFFF for c in label
        )
        and all(part not in {"", ".", ".."} for part in label.split("/"))
    )
    return label


def _relative(root, label):
    return safe_path(root / _label(label))


def _object(doc, *, required=(), optional=()):
    _require(type(doc) is dict and set(required) <= set(doc) <= set(required) | set(optional))
    return doc


def _as_of(value):
    _require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value))
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise InputError("Invalid evidence date") from None


def load_object(path):
    try:
        path = safe_path(path)
        raw = read_bounded_bytes(path, _MAX_CONFIG)
        _require(len(raw) <= _MAX_CONFIG)
        doc = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
        _bounded_structure(doc)
        _require(
            type(doc) is dict
            and type(doc.get("schema_version")) is int
            and doc["schema_version"] == 1
        )
        return path, doc
    except (OSError, ValueError, TypeError, RecursionError, UnicodeError):
        raise InputError("Invalid or unavailable input evidence") from None


def load_bundle(path, staging):
    """Copy hash-checked scanner reports into a private staging directory.

    This certifies the bytes replayed, not that the scanners actually ran or
    covered the declared revision. Never conflate replay with live execution.
    """
    path, doc = load_object(path)
    _object(doc, required=("schema_version", "as_of", "reports"), optional=("revision",))
    as_of = _as_of(doc["as_of"])
    revision = doc.get("revision")
    _require(revision is None or (type(revision) is str and _REVISION.fullmatch(revision)))
    _require(type(doc["reports"]) is list and len(doc["reports"]) <= 4)
    seen = set()
    source_ids = set()
    inputs, records = [], []
    for entry in doc["reports"]:
        _object(entry, required=("scanner", "version", "exit_code", "path", "sha256"),
                optional=("format",))
        try:
            scanner = Scanner(entry["scanner"])
            _require(scanner not in seen)
            seen.add(scanner)
            _require("format" not in entry or type(entry["format"]) is str)
            source = _relative(path.parent, entry["path"])
            info = source.stat()
            identity = (info.st_dev, info.st_ino)
            _require(identity not in source_ids)
            source_ids.add(identity)
            expected = entry["sha256"]
            _require(type(expected) is str and _DIGEST.fullmatch(expected))
            data = read_bounded_bytes(source, _MAX_REPORT)
            _require(len(data) <= _MAX_REPORT and hashlib.sha256(data).hexdigest() == expected)
            target = staging / f"{scanner.value}.json"
            with target.open("xb") as stream:
                stream.write(data)
            inputs.append(
                ReportInput(
                    scanner=scanner,
                    path=target,
                    version=entry["version"],
                    exit_code=entry["exit_code"],
                    report_format=entry.get("format"),
                )
            )
            records.append(
                {
                    "scanner": scanner.value,
                    "version": entry["version"],
                    "exit_code": entry["exit_code"],
                    "sha256": expected,
                    **({"format": entry["format"]} if "format" in entry else {}),
                }
            )
        except (OSError, ValueError, TypeError):
            raise InputError("Invalid or unavailable scanner replay evidence") from None
    return (
        as_of,
        tuple(inputs),
        {
            "mode": "saved_report_replay",
            "source_revision_declared": revision,
            "source_execution_verified": False,
            "reports": sorted(records, key=lambda entry: entry["scanner"]),
        },
    )


def load_context(path, *, as_of: date, staging: Path):
    """Snapshot explicitly paired context; the caller's revision pairing is not authenticated."""
    if path is None:
        return ContextInputs(as_of=as_of), {
            "supplied": False,
            "source_revision_verified": False,
            "files": [],
        }
    path, doc = load_object(path)
    root = path.parent
    fields = (
        "npm_lockfiles",
        "pip_role_reports",
        "pip_scope_reports",
        "source_groups",
        "pypi_modules",
        "kev_json",
        "epss_csv",
        "secret_rules",
        "workflow_files",
    )
    _object(doc, required=("schema_version", "as_of"), optional=fields)
    _require(_as_of(doc["as_of"]) == as_of)

    copied = {}
    records = []
    total = 0

    def copy_file(label):
        nonlocal total
        source = _relative(root, label)
        if source in copied:
            return copied[source]
        before = source.stat()
        _require(
            len(copied) < 256
            and before.st_size <= _MAX_REPORT
            and total + before.st_size <= 128 * 1024 * 1024
        )
        data = read_bounded_bytes(source, _MAX_REPORT)
        after = source.stat()
        _require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            and len(data) == before.st_size
        )
        target = staging / f"evidence-{len(copied):04d}"
        with target.open("xb") as stream:
            stream.write(data)
        copied[source] = target
        records.append({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
        total += len(data)
        return target

    def mapping(value):
        _require(type(value) is dict)
        return {_label(label): copy_file(file) for label, file in value.items()}

    def paths(key):
        return mapping(doc.get(key, {}))

    def maybe(value):
        return None if value is None else copy_file(value)

    scopes = doc.get("pip_scope_reports", {})
    _require(type(scopes) is dict)
    pip_scopes = {}
    for label, pair in scopes.items():
        _object(pair, optional=("production", "development"))
        pip_scopes[_label(label)] = PipScopeReports(
            production=maybe(pair.get("production")), development=maybe(pair.get("development"))
        )
    groups = doc.get("source_groups", [])
    _require(type(groups) is list)
    source_groups = {}
    for group in groups:
        _object(group, required=("ecosystem", "source_path", "files"))
        _require(group["ecosystem"] in ("npm", "PyPI"))
        key = group["ecosystem"], _label(group["source_path"])
        _require(key not in source_groups)
        source_groups[key] = mapping(group["files"])

    def strings(value):
        _require(type(value) is list and all(type(s) is str and bool(s) for s in value))
        return tuple(value)

    modules = doc.get("pypi_modules", {})
    _require(type(modules) is dict)
    _require(all(type(name) is str and bool(name) for name in modules))
    modules = {name: strings(value) for name, value in modules.items()}
    rules = _object(doc.get("secret_rules", {}), optional=("application_paths", "fixture_files"))
    context = ContextInputs(
        as_of=as_of,
        npm_lockfiles=paths("npm_lockfiles"),
        pip_role_reports=paths("pip_role_reports"),
        pip_scope_reports=pip_scopes,
        source_groups=source_groups,
        pypi_modules=modules,
        kev_json=maybe(doc.get("kev_json")),
        epss_csv=maybe(doc.get("epss_csv")),
        workflow_files=paths("workflow_files"),
        secret_rules=SecretLocationRules(
            application_paths=strings(rules.get("application_paths", [])),
            fixture_files=strings(rules.get("fixture_files", [])),
        ),
    )
    return context, {
        "supplied": True,
        "source_revision_verified": False,
        "manifest_semantic_sha256": hashlib.sha256(
            json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "files": sorted(records, key=lambda item: (item["sha256"], item["bytes"])),
    }
