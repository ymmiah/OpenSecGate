"""Combine saved scanner reports for one repository revision into v1 evidence."""

import re
import stat
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .adapters.gitleaks import read_gitleaks_json
from .adapters.osv import read_osv_json
from .adapters.semgrep import read_semgrep_sarif
from .adapters.zizmor import read_zizmor_json
from .models import Diagnostic, Finding, Scanner, ScanOutcome, ScanStatus

_READERS = {
    Scanner.SEMGREP: read_semgrep_sarif,
    Scanner.OSV: read_osv_json,
    Scanner.GITLEAKS: read_gitleaks_json,
    Scanner.ZIZMOR: read_zizmor_json,
}
_ORDER = {scanner: index for index, scanner in enumerate(Scanner)}
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportInput:
    """A trusted report reference, with the producing version and actual process exit."""

    scanner: Scanner
    path: str | Path = field(repr=False)
    version: str
    exit_code: int

    def __post_init__(self):
        if not isinstance(self.scanner, Scanner):
            raise TypeError("Expected a Scanner value")
        if not isinstance(self.path, (str, Path)):
            raise TypeError("Expected a report path")
        if not isinstance(self.version, str) or not _VERSION.fullmatch(self.version):
            raise ValueError("Expected a three-part numeric scanner version")
        if type(self.exit_code) is not int:
            raise TypeError("Expected an integer process exit code")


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
        return sum(len(scan.finding_indexes) for scan in self.scans) - len(self.findings)

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "status": self.status.value,
            "is_clean": self.is_clean,
            "finding_count": len(self.findings),
            "duplicate_count": self.duplicate_count,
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
