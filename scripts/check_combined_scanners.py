"""Replay the four saved reports or generate fresh evidence in a synthetic repository."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from check_gitleaks_adapter import RULE as SECRET_RULE
from check_osv_adapter import EXPECTED, NPM_LOCK
from check_semgrep_adapter import RULE as CODE_RULE
from check_zizmor_adapter import POSITIVE as WORKFLOW
from scanner_tools import REPORTS, ROOT, executable, verify

from opensecgate.integration import CombinedReport, ReportInput, combine_reports
from opensecgate.models import Scanner, ScanStatus

# Versions of the checked-in reports, independent of future changes to live pins.
_SNAPSHOTS = {
    Scanner.SEMGREP: ("semgrep", "sarif", "1.189.0", 0),
    Scanner.OSV: ("osv", "json", "2.8.1", 1),
    Scanner.GITLEAKS: ("gitleaks", "json", "8.30.1", 23),
    Scanner.ZIZMOR: ("zizmor", "json", "1.33.1", 14),
}


def replay(label: str) -> CombinedReport:
    return combine_reports(
        ReportInput(
            scanner=scanner,
            version=version,
            path=ROOT / "tests/fixtures" / folder / f"{label}.{suffix}",
            exit_code=code if label == "positive" else 0,
        )
        for scanner, (folder, suffix, version, code) in _SNAPSHOTS.items()
    )


def check_redacted_scan(report: Path, stderr: bytes, exit_code: int) -> None:
    # 8.30.1 uses WRN for the expected marker count as well as skipped inputs.
    for line in stderr.splitlines():
        if b"skipping" in line or (
            b"WRN" in line and not line.strip().endswith(b"WRN leaks found: 1")
        ):
            raise RuntimeError("Gitleaks reported an unexpected warning")
    if exit_code != 23 or not report.is_file():
        raise RuntimeError("Synthetic Gitleaks scan did not produce a finding report")
    items = json.loads(report.read_bytes())
    if (
        not isinstance(items, list)
        or len(items) != 1
        or not isinstance(items[0], dict)
        or any(items[0].get(key) != "REDACTED" for key in ("Match", "Secret"))
    ):
        raise RuntimeError("Expected one fully redacted synthetic marker")


def live() -> CombinedReport:
    """Use a single controlled input tree and the same release checks as readiness CI."""
    verify()
    versions = json.loads((REPORTS / "versions.json").read_text(encoding="utf-8"))
    excluded = {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "SEMGREP_APP_TOKEN",
        "ZIZMOR_GITHUB_TOKEN",
        "GITLEAKS_CONFIG",
        "GITLEAKS_CONFIG_TOML",
    }
    env = {k: v for k, v in os.environ.items() if k not in excluded}
    env["SEMGREP_SEND_METRICS"] = "off"
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        repo = root / "repo"
        workflows = repo / ".github/workflows"
        workflows.mkdir(parents=True)
        # These inputs are data only. Nothing is installed, built or executed.
        inputs = {
            "example.py": 'print("SYNTHETIC_MARKER")\n',
            "example.txt": "prefix OPENSECGATE_SYNTHETIC_MARKER suffix\n",
            "package-lock.json": json.dumps(NPM_LOCK),
            "requirements.txt": "requests==2.19.0\n",
            ".github/workflows/positive.yml": WORKFLOW,
        }
        for name, content in inputs.items():
            (repo / name).write_text(content, encoding="utf-8")
        (repo / "rules.yml").write_text(CODE_RULE, encoding="utf-8")
        (root / "rule.toml").write_text(SECRET_RULE, encoding="utf-8")
        redacted = root / "redacted.json"
        commands = {
            Scanner.SEMGREP: [
                "scan",
                "--strict",
                "--config",
                "rules.yml",
                "--metrics=off",
                "--disable-version-check",
                "--sarif",
                "example.py",
            ],
            Scanner.OSV: [
                "scan",
                "source",
                "--format",
                "json",
                "--no-resolve",
                "--all-vulns",
                "--lockfile",
                "requirements.txt",
                "--lockfile",
                "package-lock.json",
            ],
            Scanner.GITLEAKS: [
                "dir",
                ".",
                "--config",
                str(root / "rule.toml"),
                "--redact=100",
                "--exit-code=23",
                "--report-format=json",
                "--report-path",
                str(redacted),
                "--no-color",
            ],
            Scanner.ZIZMOR: [
                "--offline",
                "--strict-collection",
                "--no-config",
                "--format=json-v1",
                ".github/workflows/positive.yml",
            ],
        }
        reports = []
        for scanner, args in commands.items():
            if not repo.is_dir() or any(not (repo / f).is_file() for f in inputs):
                raise RuntimeError("Incomplete synthetic scan scope")
            process = subprocess.run(
                [str(executable(scanner.value)), *args],
                cwd=repo,
                env=env,
                capture_output=True,
                timeout=180,
                check=False,
            )
            if scanner == Scanner.GITLEAKS:
                check_redacted_scan(redacted, process.stderr, process.returncode)
                path = redacted
            else:
                path = root / f"{scanner.value}.report"
                path.write_bytes(process.stdout)
            reports.append(
                ReportInput(
                    scanner=scanner,
                    path=path,
                    version=versions[scanner.value],
                    exit_code=process.returncode,
                )
            )
        return combine_reports(reports, repository_root=repo)


def check_positive(result: CombinedReport) -> None:
    if result.status != ScanStatus.SUCCESS or result.is_clean:
        failures = [
            f"{s.scanner} ({s.exit_code}, {s.diagnostic})"
            for s in result.scans
            if s.status != ScanStatus.SUCCESS
        ]
        raise RuntimeError(f"Incomplete combined scanner evidence: {', '.join(failures)}")
    if result.duplicate_count or len(result.scans) != len(Scanner):
        raise RuntimeError("Unexpected repeated evidence in synthetic run")
    expected_rules = {
        Scanner.SEMGREP: {"opensecgate-synthetic-print"},
        Scanner.GITLEAKS: {"opensecgate-synthetic-marker"},
        Scanner.ZIZMOR: {"artipacked", "unpinned-uses"},
    }
    for scanner, expected in expected_rules.items():
        rules = [f.rule_id for f in result.findings if f.scanner == scanner]
        if sorted(rules) != sorted(expected):
            raise RuntimeError(f"Unexpected {scanner} results")
    # The live OSV advisory feed can grow. Require known aliases in both ecosystems.
    for package, alias in EXPECTED.items():
        if not any(
            item.scanner == Scanner.OSV
            and alias in item.vulnerability_ids
            and (item.package_ecosystem, item.package_name, item.package_version, item.file_path)
            == package
            for item in result.findings
        ):
            raise RuntimeError("Missing expected synthetic package evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Use the installed pinned scanners")
    parser.add_argument("--output", type=Path, help="Write a normalised JSON report")
    args = parser.parse_args()
    result = live() if args.live else replay("positive")
    check_positive(result)
    if not replay("clean").is_clean:
        raise RuntimeError("Clean fixture replay did not complete")
    mode = "live" if args.live else "fixtures"
    target = args.output or REPORTS / f"combined-{mode}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"Combined {mode}: {len(result.findings)} findings, {result.status}, "
        f"is_clean={result.is_clean}. Clean replay passed."
    )
    for scan in result.scans:
        print(
            f"{scan.scanner} {scan.version} | exit {scan.exit_code} | "
            f"{scan.status} | {len(scan.finding_indexes)} findings"
        )
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as stream:
            stream.write(f"### Combined evidence ({mode})\n\n")
            stream.write(
                "| Scanner | Version | Exit | Report | Findings |\n|---|---|---:|---|---:|\n"
            )
            for scan in result.scans:
                stream.write(
                    f"| {scan.scanner} | {scan.version} | {scan.exit_code} | "
                    f"{scan.status} | {len(scan.finding_indexes)} |\n"
                )
            stream.write(
                f"\nAll four reports were read. {len(result.findings)} synthetic findings "
                "remain after combining. The separate clean replay found zero.\n"
            )


if __name__ == "__main__":
    main()
