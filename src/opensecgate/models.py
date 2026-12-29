"""Validated common evidence for OpenSecGate (schema v1).

Scanner adapters must sanitise upstream text before constructing these models.
This module is not a scanner, secret detector or policy engine.
"""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType

from .exceptions import FindingValidationError


class Scanner(StrEnum):
    SEMGREP = "semgrep"
    OSV = "osv-scanner"
    GITLEAKS = "gitleaks"
    ZIZMOR = "zizmor"


class Category(StrEnum):
    CODE = "code"
    DEPENDENCY = "dependency"
    SECRET = "secret"
    WORKFLOW = "workflow"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class ScanStatus(StrEnum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"


class Diagnostic(StrEnum):
    REPORT_UNREADABLE = "REPORT_UNREADABLE"
    REPORT_INVALID = "REPORT_INVALID"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    INCOMPLETE_REPORT = "INCOMPLETE_REPORT"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    SCANNER_UNAVAILABLE = "SCANNER_UNAVAILABLE"


_SCANNER_CATEGORY = {
    Scanner.SEMGREP: Category.CODE,
    Scanner.OSV: Category.DEPENDENCY,
    Scanner.GITLEAKS: Category.SECRET,
    Scanner.ZIZMOR: Category.WORKFLOW,
}
_METADATA_KEYS = {
    Scanner.SEMGREP: frozenset({"end_line", "end_column"}),
    Scanner.OSV: frozenset(),
    Scanner.GITLEAKS: frozenset({"end_line", "end_column"}),
    Scanner.ZIZMOR: frozenset({"end_line", "end_column"}),
}
_SECRET_MESSAGE = "Potential secret detected."
_REQUIRED = frozenset({"scanner", "rule_id", "category", "severity", "message"})
_OPTIONAL = frozenset({
    "file_path", "line_number", "column_number", "package_ecosystem",
    "package_name", "package_version", "occurrence_index", "vulnerability_ids",
    "metadata",
})


def _invalid(name: str) -> FindingValidationError:
    return FindingValidationError(f"Invalid or missing field: {name}")


def _enum(enum_type, value, name):
    if not isinstance(value, str):
        raise _invalid(name)
    try:
        return enum_type(value)
    except ValueError:
        raise _invalid(name) from None


def _text(value, name, *, optional=False):
    if optional and value is None:
        return
    if not isinstance(value, str) or not value.strip():
        raise _invalid(name)
    if any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise _invalid(name)


def _positive(value, name):
    if value is not None and (type(value) is not int or value < 1):
        raise _invalid(name)


def _path(value):
    _text(value, "file_path", optional=True)
    if value is None:
        return
    if ("\\" in value or ":" in value
            or any(part in {"", ".", ".."} for part in value.split("/"))):
        raise _invalid("file_path")


@dataclass(frozen=True, slots=True)
class Finding:
    """One normalised finding; identity is derived, never caller-controlled."""

    scanner: Scanner
    rule_id: str
    category: Category
    severity: Severity
    message: str
    file_path: str | None = None
    line_number: int | None = None
    column_number: int | None = None
    package_ecosystem: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    occurrence_index: int | None = None
    vulnerability_ids: tuple[str, ...] = ()
    metadata: Mapping[str, int] = field(default_factory=dict, hash=False)
    finding_id: str = field(init=False)

    def __post_init__(self):
        for name, enum_type in (
            ("scanner", Scanner), ("category", Category), ("severity", Severity),
        ):
            object.__setattr__(self, name, _enum(enum_type, getattr(self, name), name))
        if _SCANNER_CATEGORY[self.scanner] != self.category:
            raise _invalid("category")
        for name in ("rule_id", "message"):
            _text(getattr(self, name), name)
        if self.scanner == Scanner.GITLEAKS and self.message != _SECRET_MESSAGE:
            raise _invalid("message")
        _path(self.file_path)
        for name in ("line_number", "column_number", "occurrence_index"):
            _positive(getattr(self, name), name)
        if self.line_number is not None and self.file_path is None:
            raise _invalid("line_number")
        if self.column_number is not None and self.line_number is None:
            raise _invalid("column_number")
        for name in ("package_ecosystem", "package_name", "package_version"):
            _text(getattr(self, name), name, optional=True)
        if self.package_name is None and (
            self.package_ecosystem is not None or self.package_version is not None
        ):
            raise _invalid("package_name")
        if self.category != Category.DEPENDENCY and any(
            x is not None for x in (self.package_ecosystem, self.package_name, self.package_version)
        ):
            raise _invalid("package_name")
        if not isinstance(self.vulnerability_ids, (list, tuple)):
            raise _invalid("vulnerability_ids")
        for value in self.vulnerability_ids:
            _text(value, "vulnerability_ids")
        object.__setattr__(self, "vulnerability_ids", tuple(self.vulnerability_ids))
        if not isinstance(self.metadata, Mapping):
            raise _invalid("metadata")
        safe = {}
        for key, value in self.metadata.items():
            if key not in _METADATA_KEYS[self.scanner] or value is None:
                raise _invalid("metadata")
            _positive(value, "metadata")
            safe[key] = value
        if "end_line" in safe and (
            self.line_number is None or safe["end_line"] < self.line_number
        ):
            raise _invalid("metadata")
        if "end_column" in safe and "end_line" not in safe:
            raise _invalid("metadata")
        if (safe.get("end_line") == self.line_number
                and self.column_number is not None
                and "end_column" in safe
                and safe["end_column"] < self.column_number):
            raise _invalid("metadata")
        object.__setattr__(self, "metadata", MappingProxyType(safe))
        object.__setattr__(self, "finding_id", self._identity())

    def _identity(self) -> str:
        values = [
            "opensecgate:finding:v1", self.scanner.value, self.rule_id,
            self.file_path, self.line_number, self.column_number,
            self.package_ecosystem, self.package_name, self.package_version,
            self.occurrence_index,
        ]
        canonical = json.dumps(values, ensure_ascii=True, separators=(",", ":"))
        return "v1:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        """Return a new JSON-compatible representation."""
        return {
            "finding_id": self.finding_id,
            "scanner": self.scanner.value,
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "message": self.message,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "column_number": self.column_number,
            "package_ecosystem": self.package_ecosystem,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "occurrence_index": self.occurrence_index,
            "vulnerability_ids": list(self.vulnerability_ids),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        """Validate wire fields and recompute the supplied identity."""
        if not isinstance(data, dict) or set(data) - (_REQUIRED | _OPTIONAL | {"finding_id"}):
            raise _invalid("finding")
        for name in sorted(_REQUIRED | {"finding_id"}):
            if name not in data:
                raise _invalid(name)
        kwargs = {key: value for key, value in data.items() if key != "finding_id"}
        result = cls(**kwargs)
        supplied = data["finding_id"]
        if not isinstance(supplied, str) or not re.fullmatch(r"v1:[a-f0-9]{64}", supplied):
            raise _invalid("finding_id")
        if supplied != result.finding_id:
            raise _invalid("finding_id")
        return result


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """A scanner execution result, distinct from individual finding severity."""

    scanner: Scanner
    status: ScanStatus
    findings: tuple[Finding, ...] = ()
    diagnostic: Diagnostic | None = None

    def __post_init__(self):
        object.__setattr__(self, "scanner", _enum(Scanner, self.scanner, "scanner"))
        object.__setattr__(self, "status", _enum(ScanStatus, self.status, "status"))
        if not isinstance(self.findings, (list, tuple)) or any(
            not isinstance(finding, Finding) or finding.scanner != self.scanner
            for finding in self.findings
        ):
            raise _invalid("findings")
        object.__setattr__(self, "findings", tuple(self.findings))
        if self.status == ScanStatus.SUCCESS:
            if self.diagnostic is not None:
                raise _invalid("diagnostic")
        else:
            object.__setattr__(
                self, "diagnostic", _enum(Diagnostic, self.diagnostic, "diagnostic")
            )

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner.value,
            "status": self.status.value,
            "findings": [finding.to_dict() for finding in self.findings],
            "diagnostic": self.diagnostic.value if self.diagnostic is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScanOutcome":
        if not isinstance(data, dict) or set(data) != {
            "scanner", "status", "findings", "diagnostic"
        }:
            raise _invalid("scan_outcome")
        if not isinstance(data["findings"], list):
            raise _invalid("findings")
        return cls(
            scanner=data["scanner"],
            status=data["status"],
            findings=tuple(Finding.from_dict(item) for item in data["findings"]),
            diagnostic=data["diagnostic"],
        )
