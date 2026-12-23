"""Exercise the adapter against fresh SARIF from the pinned Semgrep release."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from opensecgate.adapters.semgrep import read_semgrep_sarif
from opensecgate.models import ScanStatus, Severity

ROOT = Path(__file__).resolve().parents[1]
RULE = """rules:
  - id: opensecgate-synthetic-print
    languages: [python]
    message: Synthetic finding for the adapter.
    severity: WARNING
    pattern: print(...)
"""


def run_smoke(executable, output):
    pin = json.loads((ROOT / "config/scanner-versions.json").read_text())["semgrep"]["version"]
    # No inherited Semgrep API token, and all inputs are local synthetic files.
    env = {k: v for k, v in os.environ.items() if k != "SEMGREP_APP_TOKEN"}
    env["SEMGREP_SEND_METRICS"] = "off"
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True,
        timeout=60, check=True, env=env,
    ).stdout.strip()
    if version != pin:
        raise RuntimeError("Semgrep executable does not match the pinned version")

    evidence = {"scanner_version": version}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "rules.yml").write_text(RULE, encoding="utf-8")
        source = root / "example.py"
        report = root / "report.sarif"
        for label, code, expected_count in (
            ("positive", 'print("SYNTHETIC_MARKER")\n', 1),
            ("clean", "value = 1\n", 0),
        ):
            source.write_text(code, encoding="utf-8")
            with report.open("wb") as stream:
                process = subprocess.run(
                    [str(executable), "scan", "--strict", "--config", "rules.yml",
                     "--metrics=off", "--disable-version-check", "--sarif", "example.py"],
                    cwd=root, stdout=stream, stderr=subprocess.PIPE, timeout=120,
                    check=False, env=env,
                )
            outcome = read_semgrep_sarif(report, exit_code=process.returncode)
            if outcome.status != ScanStatus.SUCCESS or len(outcome.findings) != expected_count:
                raise RuntimeError(f"Semgrep {label} adapter smoke test failed")
            if expected_count:
                finding = outcome.findings[0]
                if (finding.rule_id != "opensecgate-synthetic-print"
                        or finding.severity != Severity.MEDIUM
                        or finding.file_path != "example.py" or finding.line_number != 1):
                    raise RuntimeError("Unexpected normalised Semgrep finding")
            evidence[label] = {"exit_code": process.returncode, **outcome.to_dict()}

        # An unreadable report and a nonzero execution must remain distinct
        # from the successful empty report above.
        report.unlink()
        failed = read_semgrep_sarif(report, exit_code=0)
        if failed.status != ScanStatus.FAILED:
            raise RuntimeError("Missing report was incorrectly considered successful")
        evidence["missing_report"] = failed.to_dict()

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Pinned Semgrep adapter: positive, clean and missing-report checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--semgrep", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_smoke(args.semgrep.resolve(), args.output)
