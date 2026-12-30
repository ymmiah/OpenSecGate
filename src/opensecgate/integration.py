"""Combine saved scanner reports for one repository revision into v1 evidence."""

import re
import stat
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .adapters.gitleaks import read_gitleaks_json
from .adapters.osv import read_osv_json
from .adapters.semgrep import read_semgrep_json, read_semgrep_sarif
from .adapters.zizmor import read_zizmor_json
from .models import Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus, Severity

_READERS = {
    Scanner.SEMGREP: read_semgrep_sarif,
    Scanner.OSV: read_osv_json,
    Scanner.GITLEAKS: read_gitleaks_json,
    Scanner.ZIZMOR: read_zizmor_json,
}
_ORDER = {scanner: index for index, scanner in enumerate(Scanner)}
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}")
_ZIZMOR_EXITS = {Severity.INFO: 11, Severity.LOW: 12, Severity.MEDIUM: 13, Severity.HIGH: 14}


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportInput:
    """A trusted report reference, with the producing version and actual process exit."""

    scanner: Scanner
    path: str | Path = field(repr=False)
    version: str
    exit_code: int
    report_format: str | None = None

    def __post_init__(self):
        if not isinstance(self.scanner, Scanner):
            raise TypeError("Expected a Scanner value")
        if not isinstance(self.path, (str, Path)):
            raise TypeError("Expected a report path")
        if not isinstance(self.version, str) or not _VERSION.fullmatch(self.version):
            raise ValueError("Expected a three-part numeric scanner version")
        if type(self.exit_code) is not int:
            raise TypeError("Expected an integer process exit code")
        valid = (None, "json", "sarif") if self.scanner == Scanner.SEMGREP else (None, "json")
        if self.report_format not in valid:
            raise ValueError("Unsupported scanner report format")


@dataclass(frozen=True, slots=True)
class ScanSummary:
    scanner: Scanner
    version: str | None
    exit_code: int | None
    status: ScanStatus
    diagnostic: Diagnostic | None
    finding_indexes: tuple[int, ...]

    def to_dict(self) -> dict:
        return {
            "scanner": self.scanner.value,
            "version": self.version,
            "exit_code": self.exit_code,
            "status": self.status.value,
            "diagnostic": self.diagnostic.value if self.diagnostic else None,
            "finding_count": len(self.finding_indexes),
            "finding_indexes": list(self.finding_indexes),
        }


@dataclass(frozen=True, slots=True)
class CombinedReport:
    """One ordered finding list with each contributing report accounted for."""

    scans: tuple[ScanSummary, ...]
    findings: tuple[Finding, ...]
    conflicting_ids: tuple[str, ...]

    @property
    def status(self) -> ScanStatus:
        """Never claim success for structurally invalid directly supplied evidence."""
        try:
            validate_scan(self)
        except ScanValidationError:
            # Keep recoverable finding evidence distinguishable from an empty
            # invalid report. Serialization still rejects the malformed structure.
            if type(self.findings) is tuple and any(
                type(item) is Finding for item in self.findings
            ):
                return ScanStatus.PARTIAL
            return ScanStatus.FAILED
        return self._validated_status()

    def _validated_status(self) -> ScanStatus:
        complete = {scan.scanner for scan in self.scans} == set(Scanner)
        if (
            complete
            and not self.conflicting_ids
            and all(scan.status == ScanStatus.SUCCESS for scan in self.scans)
        ):
            return ScanStatus.SUCCESS
        if self.findings or any(scan.status != ScanStatus.FAILED for scan in self.scans):
            return ScanStatus.PARTIAL
        return ScanStatus.FAILED

    @property
    def is_clean(self) -> bool:
        return self.status == ScanStatus.SUCCESS and not self.findings

    @property
    def duplicate_count(self) -> int:
        validate_scan(self)
        return self._validated_duplicate_count()

    def _validated_duplicate_count(self) -> int:
        return sum(len(scan.finding_indexes) for scan in self.scans) - len(self.findings)

    def to_dict(self) -> dict:
        """Export only structurally valid evidence; never serialize a false clean report."""
        validate_scan(self)
        status = self._validated_status()
        return {
            "schema_version": 1,
            "status": status.value,
            "is_clean": status == ScanStatus.SUCCESS and not self.findings,
            "finding_count": len(self.findings),
            "duplicate_count": self._validated_duplicate_count(),
            "conflicting_ids": list(self.conflicting_ids),
            "scans": [scan.to_dict() for scan in self.scans],
            "findings": [item.to_dict() for item in self.findings],
        }


def _finding_key(finding: Finding) -> tuple:
    # v1 identity deliberately omits these four fields. Keep different versions
    # of the evidence visible to the reviewer instead of choosing a winner.
    return (
        _ORDER[finding.scanner],
        finding.finding_id,
        finding.severity.value,
        finding.message,
        finding.vulnerability_ids,
        tuple(sorted(finding.metadata.items())),
    )


def _scan_key(scan: ScanSummary) -> tuple:
    return (
        _ORDER[scan.scanner],
        scan.version or "",
        scan.exit_code,
        scan.status.value,
        scan.diagnostic.value if scan.diagnostic else "",
        scan.finding_indexes,
    )


class ScanValidationError(ValueError):
    """Malformed combined evidence; messages use fixed codes, never raw values."""


def _require(condition, code):
    if not condition:
        raise ScanValidationError(code)


def _successful_exit(scan, findings):
    code = scan.exit_code
    if scan.scanner == Scanner.SEMGREP:
        return code == 0
    if scan.scanner == Scanner.OSV:
        return code == 0 or (code == 1 and bool(findings))
    if scan.scanner == Scanner.GITLEAKS:
        return code == (23 if findings else 0)
    return all(item.severity in _ZIZMOR_EXITS for item in findings) and code == max(
        (_ZIZMOR_EXITS[item.severity] for item in findings), default=0
    )


def validate_scan(report: CombinedReport) -> None:
    """Validate the common report boundary without claiming actual scan completeness."""
    try:
        _validate_scan(report)
    except ScanValidationError:
        raise
    except Exception:  # noqa: BLE001 - do not expose errors raised by malformed inputs.
        raise ScanValidationError("SCAN_REPORT_INVALID") from None


def _validate_scan(report: CombinedReport) -> None:
    _require(type(report) is CombinedReport, "SCAN_REPORT_TYPE")
    _require(type(report.findings) is tuple, "SCAN_FINDINGS_TYPE")
    _require(type(report.scans) is tuple, "SCAN_SUMMARIES_TYPE")
    _require(type(report.conflicting_ids) is tuple, "SCAN_CONFLICTS_TYPE")
    for finding in report.findings:
        _require(type(finding) is Finding, "SCAN_FINDING_TYPE")
        # The finding schema owns category, location, metadata and hash checks.
        try:
            _require(Finding.from_dict(finding.to_dict()) == finding, "SCAN_FINDING_INVALID")
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
            raise ScanValidationError("SCAN_FINDING_INVALID") from None
    counts = Counter(finding.finding_id for finding in report.findings)
    expected_conflicts = tuple(sorted(identity for identity, count in counts.items() if count > 1))
    _require(report.conflicting_ids == expected_conflicts, "SCAN_CONFLICTS_INCONSISTENT")
    referenced = set()
    for scan in report.scans:
        _require(type(scan) is ScanSummary, "SCAN_SUMMARY_TYPE")
        _require(isinstance(scan.scanner, Scanner), "SCAN_SCANNER_INVALID")
        _require(isinstance(scan.status, ScanStatus), "SCAN_STATUS_INVALID")
        _require(type(scan.finding_indexes) is tuple, "SCAN_REFERENCES_TYPE")
        for index in scan.finding_indexes:
            _require(
                type(index) is int and 0 <= index < len(report.findings), "SCAN_REFERENCE_INVALID"
            )
            _require(report.findings[index].scanner == scan.scanner, "SCAN_REFERENCE_OWNER")
            referenced.add(index)
        if scan.diagnostic == Diagnostic.SCANNER_UNAVAILABLE:
            _require(
                isinstance(scan.diagnostic, Diagnostic)
                and scan.status == ScanStatus.FAILED
                and scan.version is None
                and scan.exit_code is None
                and not scan.finding_indexes,
                "SCAN_UNAVAILABLE_INCONSISTENT",
            )
        else:
            _require(
                isinstance(scan.version, str) and _VERSION.fullmatch(scan.version),
                "SCAN_VERSION_INVALID",
            )
            _require(type(scan.exit_code) is int, "SCAN_EXIT_INVALID")
        if scan.status == ScanStatus.SUCCESS:
            _require(scan.diagnostic is None, "SCAN_DIAGNOSTIC_INVALID")
            _require(
                _successful_exit(scan, [report.findings[index] for index in scan.finding_indexes]),
                "SCAN_SUCCESS_EXIT_MISMATCH",
            )
        else:
            _require(isinstance(scan.diagnostic, Diagnostic), "SCAN_DIAGNOSTIC_INVALID")
            _require(
                (scan.status == ScanStatus.PARTIAL) == bool(scan.finding_indexes),
                "SCAN_STATUS_REFERENCES_MISMATCH",
            )
    _require(referenced == set(range(len(report.findings))), "SCAN_FINDINGS_UNREFERENCED")


def _file_key(path: str | Path) -> tuple[int, int] | None:
    # Only inspect the supplied report file. Detect aliases including hard links,
    # and avoid attempting to read pipes, directories or device files.
    try:
        info = Path(path).stat()
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return info.st_dev, info.st_ino


def combine_reports(
    reports: Iterable[ReportInput],
    *,
    repository_root: str | Path | None = None,
) -> CombinedReport:
    """Read all supplied files, retaining valid evidence even when a scan fails.

    Use reports from a single revision. The optional original POSIX root is
    used only for lexical path conversion. No referenced source files are read.
    """
    # Gitleaks and zizmor both write [] for a clean scan. One report path
    # cannot establish coverage by two different tools, even with exit 0.
    sources = [(report, _file_key(report.path)) for report in reports]
    owners = {}
    for report, key in sources:
        if key is not None:
            owners.setdefault(key, set()).add(report.scanner)

    results = []
    seen = set()
    unique = {}
    for report, key in sources:
        scanner = report.scanner
        reader = _READERS[scanner]
        if key is None:
            outcome = ScanOutcome(
                scanner, ScanStatus.FAILED, diagnostic=Diagnostic.REPORT_UNREADABLE
            )
        elif len(owners[key]) > 1:
            outcome = ScanOutcome(
                scanner, ScanStatus.FAILED, diagnostic=Diagnostic.UNSUPPORTED_FORMAT
            )
        elif scanner == Scanner.SEMGREP:
            if report.report_format == "json":
                outcome = read_semgrep_json(
                    report.path, exit_code=report.exit_code, expected_version=report.version
                )
            else:
                outcome = reader(report.path, exit_code=report.exit_code)
        else:
            outcome = reader(
                report.path, exit_code=report.exit_code, repository_root=repository_root
            )
        seen.add(scanner)
        results.append((report.version, report.exit_code, outcome))
        for item in outcome.findings:
            unique[_finding_key(item)] = item

    for scanner in Scanner:
        if scanner not in seen:
            unavailable = ScanOutcome(
                scanner,
                ScanStatus.FAILED,
                diagnostic=Diagnostic.SCANNER_UNAVAILABLE,
            )
            results.append((None, None, unavailable))

    keys = sorted(unique)
    indexes = {key: index for index, key in enumerate(keys)}
    findings = tuple(unique[key] for key in keys)
    counts = Counter(item.finding_id for item in findings)
    conflicts = tuple(sorted(identity for identity, count in counts.items() if count > 1))
    summaries = [
        ScanSummary(
            outcome.scanner,
            version,
            code,
            outcome.status,
            outcome.diagnostic,
            tuple(sorted(indexes[_finding_key(item)] for item in outcome.findings)),
        )
        for version, code, outcome in results
    ]
    return CombinedReport(tuple(sorted(summaries, key=_scan_key)), findings, conflicts)
