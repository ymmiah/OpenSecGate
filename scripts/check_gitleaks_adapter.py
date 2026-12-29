"""Exercise the Gitleaks adapter using only synthetic, non-credential markers."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from scanner_tools import scanner_environment

from opensecgate.adapters.gitleaks import FINDING_EXIT_CODE, read_gitleaks_json
from opensecgate.models import ScanStatus, Severity

ROOT = Path(__file__).resolve().parents[1]
RULE = """title = "OpenSecGate synthetic fixture"
[[rules]]
id = "opensecgate-synthetic-marker"
description = "Synthetic non-credential marker"
regex = '''OPENSECGATE_SYNTHETIC_MARKER'''
"""


def run_smoke(executable, output):
    env = scanner_environment()
    pin = json.loads((ROOT / "config/scanner-versions.json").read_text())["gitleaks"]["version"]
    version = subprocess.run(
        [str(executable), "version"], capture_output=True, text=True, timeout=60, check=True, env=env,
    ).stdout.strip()
    if version != pin:
        raise RuntimeError("Gitleaks executable does not match the pinned version")

    evidence = {"scanner_version": version}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        scan_root = root / "input"
        scan_root.mkdir()
        rule = root / "rule.toml"
        rule.write_text(RULE, encoding="utf-8")
        source = scan_root / "example.txt"
        command = [
            str(executable), "dir", ".", "--config", str(rule), "--redact=100",
            f"--exit-code={FINDING_EXIT_CODE}", "--report-format=json",
        ]
        for label, value, expected_exit, expected_count in (
            ("positive", "prefix OPENSECGATE_SYNTHETIC_MARKER suffix\n", FINDING_EXIT_CODE, 1),
            ("clean", "ordinary synthetic text\n", 0, 0),
        ):
            source.write_text(value, encoding="utf-8")
            report = root / f"{label}.json"
            process = subprocess.run(
                [*command, "--report-path", str(report)], cwd=scan_root,
                capture_output=True, timeout=120, check=False, env=env,
            )
            outcome = read_gitleaks_json(report, exit_code=process.returncode,
                                         repository_root=scan_root)
            if (process.returncode != expected_exit or outcome.status != ScanStatus.SUCCESS
                    or len(outcome.findings) != expected_count):
                raise RuntimeError(f"Gitleaks {label} adapter smoke test failed")
            if expected_count:
                # Inspect only a synthetic output; no raw report is uploaded.
                raw = json.loads(report.read_text(encoding="utf-8"))
                if any(item.get("Secret") != "REDACTED" or item.get("Match") != "REDACTED"
                       for item in raw):
                    raise RuntimeError("Synthetic Gitleaks report was not fully redacted")
                finding = outcome.findings[0]
                if (finding.rule_id != "opensecgate-synthetic-marker"
                        or finding.file_path != "example.txt" or finding.line_number != 1
                        or finding.column_number != 8 or finding.severity != Severity.UNKNOWN):
                    raise RuntimeError("Unexpected normalised Gitleaks finding")
            evidence[label] = {"exit_code": process.returncode, **outcome.to_dict()}

        missing_report = root / "missing.json"
        failed = read_gitleaks_json(missing_report, exit_code=0)
        if failed.status != ScanStatus.FAILED:
            raise RuntimeError("Missing report incorrectly reported as clean")
        # A custom rule can make a missing directory look like a clean scan.
        # A future execution wrapper must validate the input directory first.
        missing_scan = subprocess.run(
            [str(executable), "dir", "missing-directory", "--config", str(rule),
             "--redact=100", f"--exit-code={FINDING_EXIT_CODE}", "--report-format=json",
             "--report-path", str(missing_report)],
            cwd=scan_root, capture_output=True, timeout=60, check=False, env=env,
        )
        evidence["missing_directory_observation"] = {
            "exit_code": missing_scan.returncode,
            "report_created": missing_report.exists(),
            "directory_exists": (scan_root / "missing-directory").is_dir(),
        }
        missing_report.unlink(missing_ok=True)
        bad_rule = root / "invalid.toml"
        bad_rule.write_text("invalid = [\n", encoding="utf-8")
        invalid = subprocess.run(
            [*command, "--config", str(bad_rule), "--report-path", str(missing_report)],
            cwd=scan_root, capture_output=True, timeout=60, check=False, env=env,
        )
        failed = read_gitleaks_json(missing_report, exit_code=invalid.returncode,
                                    repository_root=scan_root)
        if invalid.returncode in (0, FINDING_EXIT_CODE) or failed.status != ScanStatus.FAILED:
            raise RuntimeError("Invalid scanner configuration incorrectly treated as clean or findings")
        evidence["failed"] = {"exit_code": invalid.returncode, **failed.to_dict()}

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Pinned Gitleaks adapter: redacted positive, clean and failed-configuration checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--gitleaks", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_smoke(args.gitleaks.resolve(), args.output)
