"""Strict local scanner orchestration for an explicitly authorised, bounded source snapshot.

The four pinned executables are installed separately by the development readiness
scripts. This runner never installs or resolves project dependencies, executes
project code/workflows, or scans repository history. OSV public advisory access
is opt-in; the default offline mode blocks if no usable local advisory DB exists.
"""

import base64
import csv
import hashlib
import io
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from ._bounded_io import read_bounded_bytes
from .advisory_evidence import read_advisory
from .dependency_path import observe_dependency_path
from .enrichment import ContextInputs, EnrichedReport, enrich_report
from .integration import CombinedReport, ReportInput, combine_reports, validate_scan
from .issue_evidence import AnchorState, NativeAnchor
from .models import Diagnostic, Scanner, ScanStatus
from .osv_cache import DatabaseEvidence, stage_databases, unchanged_databases
from .secret_source_evidence import observe_secret_source
from .source_context import observe_source_context
from .wheel_evidence import verified_wheel_modules
from .workflow_context import mutable_action_lines
from .workflow_location import read_workflow_locator

MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 16_000_000
MAX_FILES = 256
MAX_DIRS = 128
MAX_DEPTH = 24
_MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024
_MAX_CONFIG_BYTES = 256 * 1024
_CODE = {".py", ".js", ".jsx", ".ts", ".tsx"}
_TEXT = _CODE | {".txt", ".md", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini"}
_NAMES = re.compile(r"[A-Za-z0-9_.-]{1,160}")
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_PACKAGE_VERSION = re.compile(r"[0-9][A-Za-z0-9.+_-]{0,127}")
_PYPI_SPEC = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,127})==([0-9][A-Za-z0-9.+_-]{0,127})")
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+")
_REPOSITORIES = {
    Scanner.SEMGREP: "semgrep/semgrep",
    Scanner.OSV: "google/osv-scanner",
    Scanner.GITLEAKS: "gitleaks/gitleaks",
    Scanner.ZIZMOR: "zizmorcore/zizmor",
}
_BLOCKED = {
    ".semgrepignore",
    ".semgrep.yml",
    ".semgrep.yaml",
    ".gitleaks.toml",
    ".gitleaksignore",
    "osv-scanner.toml",
    ".zizmor.yml",
    ".zizmor.yaml",
    "zizmor.yml",
    "zizmor.yaml",
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    "uv.lock",
    "poetry.lock",
    "pipfile.lock",
    "pipfile",
    "yarn.lock",
    "pnpm-lock.yaml",
    "npm-shrinkwrap.json",
    "requirements.in",
    "pylock.toml",
    "setup.py",
    "setup.cfg",
    "action.yml",
    "action.yaml",
    "dependabot.yml",
    "dependabot.yaml",
}
_WARNINGS = re.compile(
    r"(?im)(?:^|\s)(?:warn(?:ing)?|err(?:or)?|fatal)\b|"
    r"(?i:failed to|could not|permission denied|skipped|skipping|timed out)"
)


class RunnerInputError(ValueError):
    """No trustworthy supported scan scope could be established."""


@dataclass(frozen=True, slots=True)
class ScanRecord:
    scanner: Scanner
    expected_version: str
    version_verified: bool
    exit_code: int | None
    status: str
    reason: str
    target_count: int

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner.value,
            "expected_version": self.expected_version,
            "version_verified": self.version_verified,
            "exit_code": self.exit_code,
            "status": self.status,
            "reason": self.reason,
            "target_count": self.target_count,
        }


@dataclass(frozen=True, slots=True)
class ScanRun:
    report: CombinedReport
    records: tuple[ScanRecord, ...]
    snapshot_sha256: str
    file_count: int
    total_bytes: int
    git_metadata_excluded: bool
    osv_network: bool
    rules_sha256: str
    gitleaks_config_sha256: str
    anchors: tuple[NativeAnchor, ...] = ()
    enriched: EnrichedReport | None = None
    snapshot_context_counts: tuple[int, int, int] = (0, 0, 0)
    osv_databases: tuple[DatabaseEvidence, ...] = ()
    wheel_evidence: tuple[dict, ...] = ()

    def to_dict(self) -> dict:
        """Fixed safe metadata only; no raw logs, report contents or absolute paths."""
        return {
            "schema_version": 1,
            "snapshot_sha256": self.snapshot_sha256,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "git_metadata_excluded": self.git_metadata_excluded,
            "osv_network": self.osv_network,
            "rules_sha256": self.rules_sha256,
            "gitleaks_config_sha256": self.gitleaks_config_sha256,
            "scanners": [item.to_dict() for item in self.records],
            "source_anchors": [item.to_dict() for item in self.anchors],
            "osv_databases": [item.to_dict() for item in self.osv_databases],
            "wheel_evidence": list(self.wheel_evidence),
            "snapshot_context": {
                "workflow_files": self.snapshot_context_counts[0],
                "npm_lockfiles": self.snapshot_context_counts[1],
                "source_groups": self.snapshot_context_counts[2],
            },
        }


@dataclass(frozen=True, slots=True)
class _Snapshot:
    files: tuple[str, ...]
    code: tuple[str, ...]
    lockfiles: tuple[str, ...]
    workflows: tuple[str, ...]
    packages: dict[str, set[tuple[str, str, str]]]
    size: int
    digest: str
    excluded: bool
    python_runtime: dict[str, frozenset[tuple[str, str]]]


class _ExecutionError(RuntimeError):
    """Fixed internal reason; never contains scanner output."""


def _json(raw):
    def unique(pairs):
        result = {}
        for key, val in pairs:
            if key in result:
                raise ValueError("Duplicate key")
            result[key] = val
        return result

    def invalid(_):
        raise ValueError("Non-JSON constant")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def _path(path) -> Path:
    """Resolve an existing lexical path without accepting symlink components."""
    try:
        supplied = Path(path)
        if ".." in supplied.parts:
            raise RunnerInputError("Traversal in explicit local path is unsupported")
        candidate = Path(os.path.abspath(supplied))
        cursor = Path(candidate.anchor)
        for part in candidate.parts[1:]:
            cursor = cursor / part
            if cursor.is_symlink():
                raise RunnerInputError("Symlink scope or trusted tool input is unsupported")
        return candidate
    except (OSError, TypeError, ValueError) as exc:
        if isinstance(exc, RunnerInputError):
            raise
        raise RunnerInputError("Invalid local path") from None


def _same_snapshot(root: Path, expected):
    try:
        rows = []
        for entry in root.rglob("*"):
            mode = entry.lstat().st_mode
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                return False
            label = entry.relative_to(root).as_posix()
            if label not in expected.files or entry.stat().st_nlink != 1:
                return False
            data = read_bounded_bytes(entry, MAX_FILE_BYTES)
            if len(data) > MAX_FILE_BYTES:
                return False
            rows.append((label, hashlib.sha256(data).hexdigest()))
        rows.sort()
        calculated = hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()
        return calculated == expected.digest
    except (OSError, ValueError, RecursionError):
        return False


def _input_file(path: Path, limit: int) -> bytes:
    path = _path(path)
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise RunnerInputError("Trusted scanner input must be a regular file")
        data = read_bounded_bytes(path, limit)
        if not data or len(data) > limit:
            raise RunnerInputError("Trusted scanner input is empty or oversized")
        return data
    except (OSError, ValueError, TypeError):
        raise RunnerInputError("Invalid trusted scanner input file") from None


def _safe_name(name):
    return bool(_NAMES.fullmatch(name)) and name not in (".", "..")


def _pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _valid_npm_name(name):
    return (
        type(name) is str
        and bool(_NPM_NAME.fullmatch(name))
        and all(part not in {".", "..", "@.", "@.."} for part in name.split("/"))
    )


def _npm_package(slot):
    if type(slot) is not str or len(slot) > 512 or not slot.startswith("node_modules/"):
        raise ValueError
    names = slot.removeprefix("node_modules/").split("/node_modules/")
    if len(names) > 32 or any(not _valid_npm_name(name) for name in names):
        raise ValueError
    return names[-1]


def _npm_references(packages):
    root = packages.get("")
    if type(root) is not dict or "workspaces" in root:
        raise ValueError
    for slot, detail in packages.items():
        if type(detail) is not dict:
            raise ValueError
        for field in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            deps = detail.get(field, {})
            if type(deps) is not dict:
                raise ValueError
            for name, spec in deps.items():
                if (
                    not _valid_npm_name(name)
                    or type(spec) is not str
                    or not re.fullmatch(r"[A-Za-z0-9~^.*<>=| +_-]{1,128}", spec)
                    or spec.startswith(
                        ("file:", "link:", "workspace:", "git", "http:", "https:", "npm:")
                    )
                ):
                    raise ValueError
                ancestors = [slot] if slot else []
                while ancestors and "/node_modules/" in ancestors[-1]:
                    ancestors.append(ancestors[-1].rsplit("/node_modules/", 1)[0])
                choices = [f"{ancestor}/node_modules/{name}" for ancestor in ancestors]
                choices.append(f"node_modules/{name}")
                if not any(choice in packages for choice in choices):
                    raise ValueError


def _package_rows(name, payload):
    """Accept only exact literal pinned Python and npm v3 lockfile dependencies."""
    try:
        if name.endswith("requirements.txt"):
            result = set()
            names = set()
            for line in payload.decode("utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = _PYPI_SPEC.fullmatch(line)
                if not match:
                    raise ValueError
                package = _pypi_name(match[1])
                if package in names:
                    raise ValueError
                names.add(package)
                result.add(("PyPI", package, match[2]))
        else:
            obj = _json(payload)
            if type(obj) is not dict or type(obj.get("lockfileVersion")) is not int:
                raise ValueError
            if obj["lockfileVersion"] != 3 or type(obj.get("packages")) is not dict:
                raise ValueError
            result = set()
            for slot, item in obj["packages"].items():
                if not slot:
                    continue
                if type(item) is not dict or item.get("link", False) is not False:
                    raise ValueError
                package = _npm_package(slot)
                version = item.get("version")
                if (
                    not _NPM_NAME.fullmatch(package)
                    or type(version) is not str
                    or not _PACKAGE_VERSION.fullmatch(version)
                    or item.get("name", package) != package
                ):
                    raise ValueError
                result.add(("npm", package, version))
            _npm_references(obj["packages"])
        if not result:
            raise ValueError
        return result
    except (ValueError, UnicodeError, KeyError, TypeError, RecursionError):
        raise RunnerInputError("Unsupported or empty dependency lockfile") from None


def _validate_paired_npm_manifests(root: Path, rows):
    for label, _ in rows:
        path = Path(label)
        if path.name != "package.json":
            continue
        lock = root / path.with_name("package-lock.json")
        try:
            manifest = _json((root / path).read_bytes())
            paired = _json(lock.read_bytes())["packages"][""]
            if type(manifest) is not dict or type(paired) is not dict:
                raise ValueError
            for field in (
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
                "workspaces",
            ):
                if field == "workspaces" and (field in manifest or field in paired):
                    raise ValueError
                if manifest.get(field, {}) != paired.get(field, {}):
                    raise ValueError
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise RunnerInputError("Missing or inconsistent paired npm manifest") from None


def _python_runtime_declarations(root, rows, packages):
    """Corroborate PEP 621 literal runtime requirements against exact local pins.

    Static declarations establish direct/runtime intent, not deployed reachability.
    No build backend, lock resolver, environment marker or source code is executed.
    """
    result = {}
    for label, _ in rows:
        path = Path(label)
        if path.name != "pyproject.toml":
            continue
        lock = path.with_name("requirements.txt").as_posix()
        try:
            doc = tomllib.loads((root / path).read_text(encoding="utf-8"))
            project = doc["project"]
            dependencies = project["dependencies"]
            if (type(project) is not dict or type(dependencies) is not list
                    or "dependencies" in project.get("dynamic", ())
                    or lock not in packages):
                raise ValueError
            pins = {name: version for eco, name, version in packages[lock] if eco == "PyPI"}
            declared = set()
            for raw in dependencies:
                if type(raw) is not str or len(raw) > 512:
                    raise ValueError
                req = Requirement(raw)
                if req.marker is not None or req.url is not None or req.extras:
                    raise ValueError
                name = _pypi_name(req.name)
                if name not in pins or not req.specifier.contains(Version(pins[name])):
                    raise ValueError
                if (name, pins[name]) in declared:
                    raise ValueError
                declared.add((name, pins[name]))
            result[lock] = frozenset(declared)
        except (OSError, ValueError, TypeError, KeyError, InvalidRequirement,
                InvalidVersion, RecursionError):
            raise RunnerInputError(
                "Unsupported or inconsistent static Python project declaration"
            ) from None
    return result


def _snapshot(root: Path, destination: Path) -> _Snapshot:
    destination.mkdir(mode=0o700)
    rows, code, lockfiles, workflows = [], [], [], []
    packages = {}
    size = 0
    expected_dirs = {"."}
    seen_dirs = set()
    excluded = False
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root.anchor, flags)
    try:
        # Never follow intermediate symlinks, even if the directory moves
        # between the initial check and this descriptor traversal.
        for part in root.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child

        def walk_error(_):
            raise RunnerInputError("Unreadable directory in scan scope")

        for current, dirs, files, dirfd in os.fwalk(
            ".", dir_fd=fd, follow_symlinks=False, onerror=walk_error
        ):
            relative = Path(current)
            if len(relative.parts) > MAX_DEPTH or len(dirs) + len(files) > MAX_FILES + MAX_DIRS:
                raise RunnerInputError("Source scope exceeds directory or depth bounds")
            seen_dirs.add(relative.as_posix())
            dirs.sort()
            files.sort()
            for name in list(dirs) + files:
                info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if not _safe_name(name) or (
                    not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode)
                ):
                    raise RunnerInputError("Unsupported path, symlink or special file in scope")
                if relative == Path(".") and name == ".git":
                    excluded = True
                    if name in dirs:
                        dirs.remove(name)
                    else:
                        files.remove(name)
                    continue
                if name.lower() in _BLOCKED or name == ".git":
                    raise RunnerInputError("Unsupported workspace metadata or dependency scope")
                if name in dirs:
                    expected_dirs.add((relative / name).as_posix())
                    if len(expected_dirs) > MAX_DIRS:
                        raise RunnerInputError("Source scope exceeds directory bounds")
            for name in files:
                path = relative / name
                label = path.as_posix()
                info = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise RunnerInputError("Special or hard-linked source file rejected")
                if (
                    len(rows) >= MAX_FILES
                    or info.st_size > MAX_FILE_BYTES
                    or size + info.st_size > MAX_TOTAL_BYTES
                    or len(label) > 512
                ):
                    raise RunnerInputError("Source scope exceeds runner bounds")
                if path.suffix.lower() not in _TEXT and name not in (".gitignore", ".editorconfig"):
                    raise RunnerInputError("Unsupported source file type")
                source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
                with os.fdopen(source, "rb") as stream:
                    actual = os.fstat(stream.fileno())
                    if (
                        not stat.S_ISREG(actual.st_mode)
                        or actual.st_nlink != 1
                        or (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)
                        or actual.st_mtime_ns != info.st_mtime_ns
                        or actual.st_size != info.st_size
                    ):
                        raise RunnerInputError("Source changed during bounded snapshot")
                    data = stream.read(MAX_FILE_BYTES + 1)
                    final = os.fstat(stream.fileno())
                    if (
                        len(data) != info.st_size
                        or len(data) > MAX_FILE_BYTES
                        or actual.st_mtime_ns != final.st_mtime_ns
                        or actual.st_size != final.st_size
                    ):
                        raise RunnerInputError("Source changed during bounded snapshot")
                try:
                    content = data.decode("utf-8")
                    if "\0" in content:
                        raise UnicodeError
                except UnicodeError:
                    raise RunnerInputError("Non-text source file is unsupported") from None
                size += len(data)
                (destination / path).parent.mkdir(parents=True, exist_ok=True)
                (destination / path).write_bytes(data)
                rows.append((label, hashlib.sha256(data).hexdigest()))
                if path.suffix in _CODE:
                    code.append(label)
                if name in {"requirements.txt", "package-lock.json"}:
                    packages[label] = _package_rows(name, data)
                    lockfiles.append(label)
                elif name.startswith("requirements") and path.suffix in {".txt", ".in"}:
                    raise RunnerInputError(
                        "Unsupported dependency file; use exact requirements.txt"
                    )
                if path.parts[:2] == (".github", "workflows"):
                    if len(path.parts) != 3 or path.suffix not in {".yml", ".yaml"}:
                        raise RunnerInputError("Unsupported GitHub workflow layout")
                    workflows.append(label)
        if expected_dirs != seen_dirs:
            raise RunnerInputError("Directory scope changed during snapshot")
        _validate_paired_npm_manifests(destination, rows)
        python_runtime = _python_runtime_declarations(destination, rows, packages)
        if not rows or not code or not lockfiles or not workflows:
            raise RunnerInputError(
                "Scope must contain source, pinned lockfile and workflow evidence"
            )
        rows.sort()
        digest = hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()
        return _Snapshot(
            tuple(row[0] for row in rows),
            tuple(sorted(code)),
            tuple(sorted(lockfiles)),
            tuple(sorted(workflows)),
            packages,
            size,
            digest,
            excluded,
            python_runtime,
        )
    except OSError:
        raise RunnerInputError("Unreadable or changing source scope") from None
    finally:
        os.close(fd)


def _validate_rules(data):
    class LocalRuleLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if type(key) is not str or key in mapping or key == "<<":
                    raise ValueError
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

    try:
        depth = 0
        for nodes, event in enumerate(yaml.parse(data, Loader=LocalRuleLoader), start=1):
            if getattr(event, "anchor", None) or getattr(event, "tag", None):
                raise ValueError
            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                depth += 1
            if isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
                depth -= 1
            if depth > 32 or nodes > 16_384:
                raise ValueError
        rules = yaml.load(data, Loader=LocalRuleLoader)
        if type(rules) is not dict or set(rules) != {"rules"}:
            raise ValueError
        if type(rules["rules"]) is not list or not rules["rules"]:
            raise ValueError
        fields = {
            "id",
            "languages",
            "message",
            "severity",
            "metadata",
            "mode",
            "pattern",
            "patterns",
            "pattern-either",
            "pattern-regex",
            "pattern-not",
            "pattern-not-regex",
            "pattern-inside",
            "pattern-not-inside",
            "metavariable-regex",
            "metavariable-pattern",
            "metavariable-comparison",
            "pattern-sources",
            "pattern-sinks",
            "pattern-sanitizers",
            "pattern-propagators",
        }
        forbidden = {
            "validator",
            "validators",
            "join",
            "paths",
            "options",
            "include",
            "r2c-internal-project-depends-on",
            "project-depends-on",
        }

        def check_nested(item):
            if type(item) is dict:
                if forbidden.intersection(key.casefold() for key in item):
                    raise ValueError
                for value in item.values():
                    check_nested(value)
            elif type(item) is list:
                for value in item:
                    check_nested(value)

        for item in rules["rules"]:
            if (
                type(item) is not dict
                or set(item) - fields
                or item.get("mode", "search") not in {"search", "taint"}
                or any(
                    key in item
                    for key in (
                        "join",
                        "paths",
                        "r2c-internal-project-depends-on",
                        "project-depends-on",
                    )
                )
                or type(item.get("languages")) is not list
                or not item["languages"]
                or not all(
                    lang in {"python", "javascript", "js", "typescript", "ts"}
                    for lang in item["languages"]
                )
            ):
                raise ValueError
            check_nested({key: value for key, value in item.items() if key != "metadata"})
    except (yaml.YAMLError, ValueError, TypeError, KeyError, RecursionError):
        raise RunnerInputError("Unsupported, malformed or non-local Semgrep rules") from None


def _pins(data: bytes):
    try:
        items = _json(data)
        if type(items) is not dict or set(items) != {"platform", *(str(s) for s in Scanner)}:
            raise ValueError
        if items["platform"] != "linux-x86_64":
            raise ValueError
        for scanner in Scanner:
            pin = items[scanner.value]
            if (
                type(pin) is not dict
                or pin.get("repository") != _REPOSITORIES[scanner]
                or type(pin.get("version")) is not str
                or not _VERSION.fullmatch(pin["version"])
            ):
                raise ValueError
            key = (
                "wheel_sha256"
                if scanner == Scanner.SEMGREP
                else "sha256"
                if scanner == Scanner.OSV
                else "executable_sha256"
            )
            if type(pin.get(key)) is not str or not _DIGEST.fullmatch(pin[key]):
                raise ValueError
        return items
    except (ValueError, KeyError, TypeError, RecursionError):
        raise RunnerInputError("Invalid scanner pin manifest") from None


def _isolated_environment(root):
    env = {
        "PATH": os.defpath,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(root / "home"),
        "XDG_CONFIG_HOME": str(root / "config"),
        "XDG_CACHE_HOME": str(root / "cache"),
        "TMPDIR": str(root / "tmp"),
        "SEMGREP_SETTINGS_FILE": str(root / "config" / "semgrep-settings.yml"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "PYTHONNOUSERSITE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for name in ("home", "config", "cache", "tmp"):
        (root / name).mkdir(mode=0o700)
    return env


def _osv_network_environment(env, target):
    """Use the operator's existing standard HTTP/TLS transport only for online OSV.

    No credential-bearing proxy URL, arbitrary inherited API key, or target
    configuration is accepted. Do not change a configured proxy or bypass it.
    """
    result = dict(env)
    try:
        for name in ("HTTP_PROXY", "HTTPS_PROXY"):
            value = os.environ.get(name) or os.environ.get(name.lower())
            if not value:
                continue
            if len(value) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in value):
                raise ValueError
            parsed = urlsplit(value)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or parsed.path not in ("", "/")
                or (parsed.port is not None and not 1 <= parsed.port <= 65535)
            ):
                raise ValueError
            result[name] = value
        no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy")
        if no_proxy:
            if len(no_proxy) > 4096 or re.fullmatch(r"[A-Za-z0-9.,:*_/%\[\] -]+", no_proxy) is None:
                raise ValueError
            result["NO_PROXY"] = no_proxy
        for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
            value = os.environ.get(name)
            if value:
                path = _path(value)
                if (
                    not Path(value).is_absolute()
                    or path.is_relative_to(target)
                    or (not path.is_file() if name == "SSL_CERT_FILE" else not path.is_dir())
                ):
                    raise ValueError
                result[name] = str(path)
    except (OSError, ValueError, TypeError):
        raise _ExecutionError("NETWORK_CONFIGURATION_INVALID") from None
    return result


# A small fixed trusted launcher applies resource limits before exec. It avoids
# preexec_fn (unsafe in threaded Python callers), shell parsing and target code.
_LIMIT_LAUNCHER = (
    "import os,resource,sys;"
    "cap=int(sys.argv[1]);resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap));"
    "os.execv(sys.argv[2],sys.argv[2:])"
)


def _execute(command, *, cwd, env, timeout, work):
    """Never inherit credentials or a terminal; bound outputs and kill the process group."""
    out, err = work / "stdout", work / "stderr"
    try:
        with out.open("wb") as stdout, err.open("wb") as stderr:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-c",
                    _LIMIT_LAUNCHER,
                    str(MAX_REPORT_BYTES),
                    *(str(item) for item in command),
                ],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                shell=False,
                start_new_session=True,
            )
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise _ExecutionError("TIMEOUT") from None
        # A child must not remain running after its parent exits.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if out.stat().st_size >= MAX_REPORT_BYTES or err.stat().st_size >= MAX_REPORT_BYTES:
            raise _ExecutionError("OUTPUT_LIMIT")
        return code, out.read_bytes(), err.read_bytes()
    except (OSError, subprocess.SubprocessError):
        raise _ExecutionError("EXECUTION_FAILED") from None


def _verify_semgrep_install(executable, pin):
    """Check installer wheel provenance and installed launcher/core RECORD hashes.

    RECORD is local installation metadata, not independently signed. A trusted
    installation remains required; this detects ordinary post-install changes.
    """
    try:
        venv = executable.parent.parent
        installation = venv.parent.parent / "reports/scanners/installation.json"
        proof = _json(_input_file(installation, _MAX_CONFIG_BYTES))["semgrep"]
        if proof["version"] != pin["version"] or proof["sha256"] != pin["wheel_sha256"]:
            raise _ExecutionError("SEMGREP_INSTALL_PIN_MISMATCH")
        record_paths = list(
            venv.glob(f"lib/python*/site-packages/semgrep-{pin['version']}.dist-info/RECORD")
        )
        if len(record_paths) != 1:
            raise _ExecutionError("SEMGREP_INSTALL_RECORD_UNAVAILABLE")
        record_path = _path(record_paths[0])
        data = _input_file(record_path, 4 * 1024 * 1024)
        expected_entries = {
            "../../../bin/semgrep": executable,
            "semgrep/bin/semgrep-core": record_path.parent.parent / "semgrep/bin/semgrep-core",
        }
        verified = set()
        for row in csv.reader(io.StringIO(data.decode("utf-8"))):
            if not row or row[0] not in expected_entries:
                continue
            if len(row) != 3 or row[0] in verified:
                raise ValueError
            item = _path(expected_entries[row[0]])
            if not item.is_file() or not item.is_relative_to(venv):
                raise ValueError
            if item.stat().st_size > _MAX_BINARY_BYTES or str(item.stat().st_size) != row[2]:
                raise ValueError
            with item.open("rb") as stream:
                actual = base64.urlsafe_b64encode(hashlib.file_digest(stream, "sha256").digest())
            if row[1] != "sha256=" + actual.decode("ascii").rstrip("="):
                raise ValueError
            verified.add(row[0])
        if verified != set(expected_entries):
            raise ValueError
    except (ValueError, OSError, KeyError, TypeError, UnicodeError, csv.Error):
        raise _ExecutionError("SEMGREP_INSTALL_INTEGRITY_UNVERIFIED") from None


def _verify(scanner, executable, pin, *, env, work, timeout):
    try:
        executable = _path(executable)
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise _ExecutionError("MISSING_EXECUTABLE")
        if scanner == Scanner.SEMGREP:
            _verify_semgrep_install(executable, pin)
        else:
            if executable.stat().st_size > _MAX_BINARY_BYTES:
                raise _ExecutionError("EXECUTABLE_DIGEST_MISMATCH")
            with executable.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            expected = pin.get("executable_sha256", pin.get("sha256"))
            if digest != expected:
                raise _ExecutionError("EXECUTABLE_DIGEST_MISMATCH")
        code, out, err = _execute(
            [executable, "--disable-version-check", "--version"]
            if scanner == Scanner.SEMGREP
            else [executable, "version" if scanner == Scanner.GITLEAKS else "--version"],
            cwd=work,
            env=env,
            timeout=timeout,
            work=work,
        )
        version = pin["version"]
        expected = {
            Scanner.SEMGREP: version,
            Scanner.OSV: f"osv-scanner version: {version}",
            Scanner.GITLEAKS: version,
            Scanner.ZIZMOR: f"zizmor {version}",
        }[scanner]
        if code or expected.encode() not in (out + b"\n" + err).splitlines():
            raise _ExecutionError("VERSION_MISMATCH")
        return executable
    except (OSError, RunnerInputError):
        raise _ExecutionError("UNTRUSTED_EXECUTABLE") from None


def _rel(path, root):
    item = Path(path)
    if item.is_absolute():
        item = item.relative_to(root)
    return item.as_posix()


def _covered(scanner, output, stderr, snapshot, root):
    """Corroborate scanner-reported coverage rather than trust exit zero."""
    try:
        log = stderr.decode("utf-8")
        if _WARNINGS.search(log):
            return False
        if scanner == Scanner.SEMGREP:
            report = _json(output)
            paths = report["paths"]
            return (
                report["errors"] == []
                and type(paths["scanned"]) is list
                and {_rel(path, root) for path in paths["scanned"]} == set(snapshot.code)
            )
        if scanner == Scanner.GITLEAKS:
            count = re.findall(r"scanned ~[^\r\n]+?\(([0-9]+) bytes\)", log)
            findings = _json(output)
            return (
                count == [str(snapshot.size)]
                and type(findings) is list
                and all(
                    type(item) is dict and item.get("Secret") == item.get("Match") == "REDACTED"
                    for item in findings
                )
            )
        if scanner == Scanner.ZIZMOR:
            observed = re.findall(r"(?m)^.*\bcompleted ([^\r\n]+)$", log)
            return {_rel(path, root) for path in observed} == set(snapshot.workflows)
        report = _json(output)
        observed = {}
        for row in report["results"]:
            key = _rel(row["source"]["path"], root)
            if key in observed:
                return False
            found = set()
            for item in row["packages"]:
                detail = item["package"]
                ecosystem, name, version = detail["ecosystem"], detail["name"], detail["version"]
                if ecosystem == "PyPI":
                    name = _pypi_name(name)
                found.add((ecosystem, name, version))
            observed[key] = found
        return observed == snapshot.packages
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, UnicodeError):
        return False


def _scan(scanner, executable, *, root, work, env, snapshot, timeout, allow_network, rules, config):
    report = work / "report"
    if scanner == Scanner.SEMGREP:
        command = [
            executable,
            "scan",
            "--strict",
            "--config",
            rules,
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--disable-nosem",
            "--no-rewrite-rule-ids",
            "--max-target-bytes",
            str(MAX_FILE_BYTES),
            "--json",
            "--sarif-output",
            report,
            *(f"./{path}" for path in snapshot.code),
        ]
    elif scanner == Scanner.OSV:
        empty_config = work / "osv-scanner.toml"
        empty_config.touch()
        command = [
            executable,
            "scan",
            "source",
            "--format=json",
            "--verbosity=warn",
            "--no-resolve",
            "--all-vulns",
            "--all-packages",
            "--config",
            empty_config,
        ]
        if not allow_network:
            command.append("--offline")
        for path in snapshot.lockfiles:
            command.extend(["--lockfile", path])
    elif scanner == Scanner.GITLEAKS:
        empty_ignore = work / "ignore"
        empty_ignore.touch()
        command = [
            executable,
            "dir",
            ".",
            "--config",
            config,
            "--ignore-gitleaks-allow",
            "--gitleaks-ignore-path",
            empty_ignore,
            "--no-banner",
            "--no-color",
            "--redact=100",
            "--exit-code=23",
            "--report-format=json",
            "--report-path=-",
        ]
    else:
        command = [
            executable,
            "--offline",
            "--strict-collection",
            "--no-config",
            "--no-ignores",
            "--no-progress",
            "--color",
            "never",
            "--format=json-v1",
            *snapshot.workflows,
        ]
    code, output, stderr = _execute(command, cwd=root, env=env, timeout=timeout, work=work)
    if scanner != Scanner.SEMGREP:
        report.write_bytes(output)
    try:
        if report.is_symlink() or not stat.S_ISREG(report.stat().st_mode):
            raise _ExecutionError("REPORT_UNREADABLE")
        if report.stat().st_size >= MAX_REPORT_BYTES:
            raise _ExecutionError("OUTPUT_LIMIT")
    except OSError:
        raise _ExecutionError("REPORT_UNREADABLE") from None
    covered = _covered(scanner, output, stderr, snapshot, root)
    if scanner == Scanner.SEMGREP and covered:
        try:
            json_records = _json(output)["results"]
            sarif_records = [
                row for run in _json(report.read_bytes())["runs"] for row in run["results"]
            ]
            covered = type(json_records) is list and len(json_records) == len(sarif_records)
        except (ValueError, KeyError, TypeError, OSError, RecursionError):
            covered = False
    return code, report, covered


def _valid_reported_lines(finding, root, line_cache):
    """Check line bounds in the validated snapshot without retaining source text.

    End coordinates may point just past a final newline. Column semantics differ
    across scanners, so this validates line bounds, not column or rule semantics.
    """
    if finding.file_path is None or finding.line_number is None:
        return True
    try:
        if finding.file_path not in line_cache:
            data = read_bounded_bytes(root / finding.file_path, MAX_FILE_BYTES)
            if not data or len(data) > MAX_FILE_BYTES:
                return False
            # Physical LF/CRLF lines. Some scanners use an exclusive EOF end point.
            lines = data.count(b"\n") + (not data.endswith(b"\n"))
            line_cache[finding.file_path] = (lines, lines + int(data.endswith(b"\n")))
        lines, end_limit = line_cache[finding.file_path]
        return (
            1 <= finding.line_number <= lines
            and finding.metadata.get("end_line", finding.line_number) <= end_limit
        )
    except (OSError, ValueError):
        return False


def _native_anchor(finding, root, snapshot, cache, *, config_data=None):
    """Derive minimal actual source observations, never copy source text."""
    if finding.file_path is None:
        source_context = (observe_source_context(finding, b'')
                          if finding.scanner == Scanner.SEMGREP else None)
        secret_source = (observe_secret_source(finding, None, configuration=config_data)
                         if finding.scanner == Scanner.GITLEAKS else None)
        return NativeAnchor(finding.finding_id, AnchorState.UNKNOWN, source_context=source_context,
                            secret_source=secret_source)
    state = AnchorState.FILE
    line = finding.line_number
    if line is not None:
        state = AnchorState.LINE
    if finding.scanner == Scanner.OSV and finding.package_name is not None:
        name = finding.package_name
        if finding.package_ecosystem == "PyPI":
            name = _pypi_name(name)
        if (finding.package_ecosystem, name, finding.package_version) in snapshot.packages.get(
            finding.file_path, set()
        ):
            state = AnchorState.PACKAGE
    needs_pin = (
        state == AnchorState.PACKAGE and finding.package_ecosystem == "PyPI"
        and finding.line_number is None and Path(finding.file_path).name == "requirements.txt"
    )
    needs_ref = (
        state == AnchorState.LINE and finding.scanner == Scanner.ZIZMOR
        and finding.rule_id == "unpinned-uses"
    )
    if needs_pin:
        if finding.file_path not in cache:
            cache[finding.file_path] = read_bounded_bytes(
                root / finding.file_path, MAX_FILE_BYTES
            ).decode("utf-8").split("\n")
        lines = cache[finding.file_path]
        matches = []
        for number, value in enumerate(lines, 1):
            match = _PYPI_SPEC.fullmatch(value.strip())
            if match and _pypi_name(match[1]) == name and match[2] == finding.package_version:
                matches.append(number)
        if len(matches) == 1:
            state, line = AnchorState.PIN, matches[0]
    if needs_ref:
        key = (finding.file_path, "mutable-lines")
        if key not in cache:
            cache[key] = mutable_action_lines(root / finding.file_path)
        if line in cache[key]:
            state = AnchorState.MUTABLE_REF
    dependency_path = (observe_dependency_path(finding, root, snapshot)
                       if state in {AnchorState.PIN, AnchorState.PACKAGE} else None)
    source_context = None
    if finding.scanner == Scanner.SEMGREP:
        key = (finding.file_path, 'source-bytes')
        if key not in cache:
            cache[key] = read_bounded_bytes(root / finding.file_path, MAX_FILE_BYTES)
        source_context = observe_source_context(finding, cache[key])
    workflow_fact = None
    if finding.scanner == Scanner.ZIZMOR:
        key = (finding.file_path, "workflow-locator")
        if key not in cache:
            cache[key] = read_workflow_locator(root / finding.file_path)
        locator = cache[key]
        if locator is not None:
            workflow_fact = locator.locate(finding)
    secret_source = None
    if finding.scanner == Scanner.GITLEAKS:
        key = (finding.file_path, "source-bytes")
        if key not in cache:
            cache[key] = read_bounded_bytes(root / finding.file_path, MAX_FILE_BYTES)
        secret_source = observe_secret_source(finding, cache[key], configuration=config_data)
    return NativeAnchor(finding.finding_id, state, line, dependency_path=dependency_path,
                        source_context=source_context, workflow_location=workflow_fact,
                        secret_source=secret_source)


def _snapshot_context(inputs, root, snapshot):
    """Derive only same-snapshot context whose scope can be established.

    Native workflow and npm topology evidence is authoritative for scanned files.
    Do not guess Python import names, production role, credential validity,
    deployed permissions, or exploitation intelligence. Source groups are
    confined to the closest matching manifest; shared imports are not assumed.
    """
    workflows = {label: root / label for label in snapshot.workflows}
    npm = {label: root / label for label in snapshot.lockfiles
           if Path(label).name == "package-lock.json"}
    groups = dict(inputs.source_groups)
    native_groups = 0
    for ecosystem, basename, suffixes in (
        ("npm", "package-lock.json", {".js", ".jsx", ".ts", ".tsx"}),
        ("PyPI", "requirements.txt", {".py"}),
    ):
        manifests = {Path(label).parent: label for label in snapshot.lockfiles
                     if Path(label).name == basename}
        owned = {label: {} for label in manifests.values()}
        for label in snapshot.code:
            path = Path(label)
            if path.suffix not in suffixes:
                continue
            # Nearest enclosing manifest owns the local source group. Sibling
            # and nested project boundaries cannot inflate another scope.
            owner = next((manifests[parent] for parent in path.parents if parent in manifests),
                         None)
            if owner is not None:
                owned[owner][label] = root / label
        for label, files in owned.items():
            # A native finding should not get unverified external file content.
            groups.pop((ecosystem, label), None)
            if files:
                groups[(ecosystem, label)] = files
                native_groups += 1
    return replace(inputs, workflow_files=workflows, npm_lockfiles=npm,
                   source_groups=groups, native_workflow_scoping=True, native_import_locations=True,
                   python_runtime_declarations=getattr(snapshot, "python_runtime", {})), (
                       len(workflows), len(npm), native_groups
                   )


def run_scanners(
    project_root: Path,
    *,
    tools_root: Path,
    pin_manifest: Path,
    semgrep_rules: Path,
    gitleaks_config: Path,
    authorized: bool,
    allow_osv_network: bool = False,
    timeout_seconds: int = 120,
    context_inputs: ContextInputs | None = None,
) -> ScanRun:
    """Scan a local, supported and explicitly authorised read-only source snapshot.

    Scanner rules, config, executable installations and pins must be trusted
    operator inputs outside the target directory. This is not a security
    sandbox for malicious scanner executables or a complete coverage guarantee.
    """
    if authorized is not True or type(allow_osv_network) is not bool:
        raise RunnerInputError("Explicit local scan authorisation is required")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 300:
        raise RunnerInputError("Scanner timeout is outside supported bounds")
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        raise RunnerInputError("Native scanner runner supports Linux x86-64 only")
    target = _path(project_root)
    tool_dir = _path(tools_root)
    pin_path, rules_path, config_path = map(_path, (pin_manifest, semgrep_rules, gitleaks_config))
    if not target.is_dir() or target == Path(target.anchor):
        raise RunnerInputError("Local target directory is missing or invalid")
    if any(path.is_relative_to(target) for path in (tool_dir, pin_path, rules_path, config_path)):
        raise RunnerInputError("Trusted scanner inputs must be outside the target directory")
    pins = _pins(_input_file(pin_path, _MAX_CONFIG_BYTES))
    rules_data = _input_file(rules_path, _MAX_CONFIG_BYTES)
    config_data = _input_file(config_path, _MAX_CONFIG_BYTES)
    _validate_rules(rules_data)
    try:
        config_obj = tomllib.loads(config_data.decode("utf-8"))
        if set(config_obj) - {"title", "extend", "rules", "allowlist", "allowlists"}:
            raise ValueError
        extend = config_obj.get("extend", {})
        if type(extend) is not dict or set(extend) - {"useDefault"}:
            raise ValueError
        if "useDefault" in extend and type(extend["useDefault"]) is not bool:
            raise ValueError
        configured_rules = config_obj.get("rules", [])
        if type(configured_rules) is not list or not all(
            type(row) is dict for row in configured_rules
        ):
            raise ValueError
        if not configured_rules and extend.get("useDefault") is not True:
            raise ValueError
    except (ValueError, UnicodeError, TypeError):
        raise RunnerInputError("Gitleaks config must not extend an external file") from None
    if tool_dir.exists() and not tool_dir.is_dir():
        raise RunnerInputError("Invalid trusted scanner installation directory")
    with tempfile.TemporaryDirectory(prefix="opensecgate-scan-") as temporary:
        temp = Path(temporary)
        scan_root = temp / "source"
        snapshot = _snapshot(target, scan_root)
        rules = temp / "rules.yml"
        config = temp / "gitleaks.toml"
        rules.write_bytes(rules_data)
        config.write_bytes(config_data)
        env = _isolated_environment(temp)
        # An optional, separately reviewed local database cache is allowed
        # only outside the source scope; we never download or update it.
        databases = ()
        db_ready = True
        db_stale = False
        staged_databases = temp / "verified-osv-db"
        if not allow_osv_network:
            ecosystems = {row[0] for rows in snapshot.packages.values() for row in rows}
            databases = stage_databases(
                tool_dir / "osv-db-cache", staged_databases, ecosystems,
                context_inputs.as_of if context_inputs is not None else date.today(),
            )
            db_ready = all(row.status in {"VERIFIED", "STALE"} for row in databases)
            db_stale = any(row.status == "STALE" for row in databases)
            if db_ready:
                env["OSV_SCALIBR_LOCAL_DB_CACHE_DIRECTORY"] = str(staged_databases)
                env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(staged_databases)
        inputs, records, incomplete = [], [], set()
        counts = dict(
            zip(
                Scanner,
                map(len, (snapshot.code, snapshot.lockfiles, snapshot.files, snapshot.workflows)),
                strict=True,
            )
        )
        for scanner in Scanner:
            pin = pins[scanner.value]
            work = temp / scanner.value
            work.mkdir(mode=0o700)
            executable = (
                tool_dir / "semgrep-venv/bin/semgrep"
                if scanner == Scanner.SEMGREP
                else tool_dir / "bin" / scanner.value
            )
            verified, code = False, None
            try:
                executable = _verify(
                    scanner, executable, pin, env=env, work=work, timeout=min(30, timeout_seconds)
                )
                verified = True
                if scanner == Scanner.OSV and not db_ready:
                    raise _ExecutionError("OFFLINE_OSV_CACHE_UNVERIFIED")
                scan_env = (
                    _osv_network_environment(env, target)
                    if scanner == Scanner.OSV and allow_osv_network
                    else env
                )
                code, report, covered = _scan(
                    scanner,
                    executable,
                    root=scan_root,
                    work=work,
                    env=scan_env,
                    snapshot=snapshot,
                    timeout=timeout_seconds,
                    allow_network=allow_osv_network,
                    rules=rules,
                    config=config,
                )
                inputs.append(
                    ReportInput(
                        scanner=scanner, path=report, version=pin["version"], exit_code=code
                    )
                )
                if not covered or (scanner == Scanner.OSV and db_stale):
                    incomplete.add(scanner)
                reason = (
                    "OFFLINE_OSV_CACHE_STALE" if scanner == Scanner.OSV and db_stale
                    else "SCAN_REPORTED" if covered else "COVERAGE_UNVERIFIED"
                )
            except _ExecutionError as exc:
                reason = str(exc)
            records.append(
                ScanRecord(
                    scanner, pin["version"], verified, code, "FAILED", reason, counts[scanner]
                )
            )
        if not _same_snapshot(scan_root, snapshot):
            raise RunnerInputError("Scanner altered the read-only source snapshot")
        db_changed = bool(databases and db_ready and not unchanged_databases(
            staged_databases, databases
        ))
        if db_changed:
            inputs = [item for item in inputs if item.scanner != Scanner.OSV]
            db_ready = False
            databases = tuple(DatabaseEvidence(row.ecosystem, "CHANGED") for row in databases)
        combined = combine_reports(inputs, repository_root=scan_root)
        allowed = {
            Scanner.SEMGREP: set(snapshot.code),
            Scanner.OSV: set(snapshot.lockfiles),
            Scanner.GITLEAKS: set(snapshot.files),
            Scanner.ZIZMOR: set(snapshot.workflows),
        }
        # Reject a scanner's entire report if it identifies paths outside the
        # actual snapshot. A missing location is not fabricated; mark partial.
        outside = {
            finding.scanner
            for finding in combined.findings
            if finding.file_path is not None and finding.file_path not in allowed[finding.scanner]
        }
        line_cache = {}
        invalid_lines = {
            finding.scanner
            for finding in combined.findings
            if finding.scanner not in outside
            and not _valid_reported_lines(finding, scan_root, line_cache)
        }
        rejected = outside | invalid_lines
        if rejected:
            combined = combine_reports(
                [item for item in inputs if item.scanner not in rejected],
                repository_root=scan_root,
            )
        scans = tuple(
            replace(
                scan,
                status=ScanStatus.PARTIAL if scan.finding_indexes else ScanStatus.FAILED,
                diagnostic=Diagnostic.INCOMPLETE_REPORT,
            )
            if scan.scanner in incomplete and scan.status == ScanStatus.SUCCESS
            else scan
            for scan in combined.scans
        )
        combined = replace(combined, scans=scans)
        validate_scan(combined)
        summaries = {item.scanner: item for item in combined.scans}
        records = tuple(
            replace(
                item,
                status=summaries[item.scanner].status.value,
                reason="OFFLINE_OSV_CACHE_CHANGED"
                if item.scanner == Scanner.OSV and db_changed
                else "OUT_OF_SCOPE_REPORT"
                if item.scanner in outside
                else "INVALID_LOCATION_REPORT"
                if item.scanner in invalid_lines
                else (
                    summaries[item.scanner].diagnostic.value
                    if item.reason == "SCAN_REPORTED" and summaries[item.scanner].diagnostic
                    else item.reason
                ),
            )
            for item in records
        )
        anchor_cache = {}
        anchors = [
            _native_anchor(finding, scan_root, snapshot, anchor_cache, config_data=config_data)
            for finding in combined.findings
        ]
        for database in databases:
            if database.status not in {"VERIFIED", "STALE"} or not db_ready:
                continue
            archive_path = staged_databases / "osv-scalibr" / database.ecosystem / "all.zip"
            try:
                with zipfile.ZipFile(archive_path) as archive:
                    for index, finding in enumerate(combined.findings):
                        if finding.package_ecosystem == database.ecosystem:
                            advisory = read_advisory(archive, database.sha256, finding)
                            if advisory is not None:
                                anchors[index] = replace(anchors[index], advisory=advisory)
            except (OSError, ValueError, zipfile.BadZipFile):
                continue
        anchors = tuple(anchors)
        enriched = None
        context_counts = (0, 0, 0)
        wheel_facts = ()
        if context_inputs is not None:
            native_inputs, context_counts = _snapshot_context(context_inputs, scan_root, snapshot)
            python_pins = {(name, version) for rows in snapshot.packages.values()
                           for eco, name, version in rows if eco == "PyPI"}
            module_map, wheel_facts = verified_wheel_modules(
                tool_dir / "wheel-evidence", python_pins
            )
            mappings = dict(native_inputs.pypi_modules)
            for name, modules in module_map.items():
                if name in mappings and tuple(sorted(mappings[name])) != modules:
                    del mappings[name]  # Contradictory mappings cannot establish a match.
                else:
                    mappings[name] = modules
            native_inputs = replace(native_inputs, pypi_modules=mappings)
            enriched = enrich_report(combined, inputs=native_inputs)
        if not _same_snapshot(scan_root, snapshot):
            raise RunnerInputError("Source snapshot changed while checking locations or context")
        return ScanRun(
            combined,
            records,
            snapshot.digest,
            len(snapshot.files),
            snapshot.size,
            snapshot.excluded,
            allow_osv_network,
            hashlib.sha256(rules_data).hexdigest(),
            hashlib.sha256(config_data).hexdigest(),
            anchors,
            enriched,
            context_counts,
            databases,
            wheel_facts,
        )
