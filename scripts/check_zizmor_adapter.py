"""Exercise zizmor offline on temporary, never-executed synthetic workflows."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from scanner_tools import scanner_environment

from opensecgate.adapters.zizmor import read_zizmor_json
from opensecgate.models import ScanStatus, Severity

ROOT = Path(__file__).resolve().parents[1]
POSITIVE = """name: Synthetic
on: [push]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - run: echo smoke
"""
CLEAN = """name: Clean synthetic
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - run: echo smoke
"""


def run_smoke(executable, output):
    env = scanner_environment()
    pin = json.loads((ROOT / "config/scanner-versions.json").read_text())["zizmor"]["version"]
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=60, check=True, env=env,
    ).stdout.strip()
    if version != f"zizmor {pin}":
        raise RuntimeError("zizmor executable does not match the pinned version")
    evidence = {"scanner_version": pin}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        repository = root / "repo"
        workflows = repository / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "positive.yml").write_text(POSITIVE, encoding="utf-8")
        (workflows / "clean.yml").write_text(CLEAN, encoding="utf-8")
        (workflows / "malformed.yml").write_text("name: [not closed\n", encoding="utf-8")
        command = [str(executable), "--offline", "--strict-collection", "--no-config",
                   "--format=json-v1"]
        for label, name, expected_exit, status, count in (
            ("positive", "positive.yml", 14, ScanStatus.SUCCESS, 2),
            ("clean", "clean.yml", 0, ScanStatus.SUCCESS, 0),
            ("missing_input", "missing.yml", 1, ScanStatus.FAILED, 0),
            ("malformed_input", "malformed.yml", 1, ScanStatus.FAILED, 0),
            ("strict_mixed", None, 1, ScanStatus.FAILED, 0),
        ):
            target = Path(".github/workflows")
            if name is not None:
                target /= name
            result = subprocess.run(
                [*command, str(target)], cwd=repository, capture_output=True, timeout=120, check=False, env=env,
            )
            report = root / f"{label}.json"
            report.write_bytes(result.stdout)
            outcome = read_zizmor_json(report, exit_code=result.returncode,
                                       repository_root=repository)
            if (result.returncode != expected_exit or outcome.status != status
                    or len(outcome.findings) != count):
                raise RuntimeError(f"zizmor {label} adapter smoke test failed")
            if label == "positive":
                by_rule = {finding.rule_id: finding for finding in outcome.findings}
                item = by_rule["unpinned-uses"]
                if (item.severity != Severity.HIGH or item.file_path != ".github/workflows/positive.yml"
                        or item.line_number != 8 or item.column_number != 15
                        or by_rule["artipacked"].severity != Severity.MEDIUM):
                    raise RuntimeError("Unexpected normalised zizmor location or severity")
            evidence[label] = {"exit_code": result.returncode, **outcome.to_dict()}

        # Demonstrate why strict collection is part of the report contract.
        relaxed = subprocess.run(
            [str(executable), "--offline", "--no-config", "--format=json-v1", ".github/workflows"],
            cwd=repository, capture_output=True, timeout=120, check=False, env=env,
        )
        evidence["relaxed_collection_observation"] = {
            "exit_code": relaxed.returncode,
            "parse_warning": b"failed to parse input" in relaxed.stderr,
            "reported_records": len(json.loads(relaxed.stdout)),
        }
        if not evidence["relaxed_collection_observation"]["parse_warning"]:
            raise RuntimeError("Expected malformed-input collection warning not observed")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print("Pinned zizmor adapter: positive, clean, missing and strict malformed-input checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--zizmor", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_smoke(args.zizmor.resolve(), args.output)
