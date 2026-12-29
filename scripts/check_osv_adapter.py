"""Run the OSV adapter on fresh, synthetic npm and PyPI lockfile evidence."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from scanner_tools import scanner_environment

from opensecgate.adapters.osv import read_osv_json
from opensecgate.models import ScanStatus

ROOT = Path(__file__).resolve().parents[1]
NPM_LOCK = {
    "name": "opensecgate-synthetic",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "opensecgate-synthetic", "version": "1.0.0",
             "dependencies": {"lodash": "4.17.20"}},
        "node_modules/lodash": {"version": "4.17.20"},
    },
}
EXPECTED = {
    ("PyPI", "requests", "2.19.0", "requirements.txt"): "CVE-2018-18074",
    ("npm", "lodash", "4.17.20", "package-lock.json"): "CVE-2021-23337",
}


def run_smoke(executable, output):
    env = scanner_environment()
    pin = json.loads((ROOT / "config/scanner-versions.json").read_text())["osv-scanner"]["version"]
    version = subprocess.run(
        [str(executable), "--version"], text=True, capture_output=True, timeout=60, check=True, env=env,
    )
    if f"osv-scanner version: {pin}" not in (version.stdout + version.stderr).splitlines():
        raise RuntimeError("OSV-Scanner executable does not match the pinned version")

    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
        (root / "package-lock.json").write_text(json.dumps(NPM_LOCK), encoding="utf-8")
        report = root / "positive.json"
        command = [str(executable), "scan", "source", "--format", "json",
                   "--no-resolve", "--all-vulns"]
        # The intentionally old dependencies are only manifest entries. No
        # package installation, project build or execution occurs.
        with report.open("wb") as stream:
            result = subprocess.run(
                [*command, "--lockfile", "requirements.txt", "--lockfile", "package-lock.json"],
                cwd=root, stdout=stream, stderr=subprocess.PIPE, timeout=180, check=False, env=env,
            )
        outcome = read_osv_json(report, exit_code=result.returncode, repository_root=root)
        if result.returncode != 1 or outcome.status != ScanStatus.SUCCESS:
            raise RuntimeError("OSV vulnerability scan or adapter failed")
        for (ecosystem, name, package_version, path), aid in EXPECTED.items():
            if not any(
                (item.package_ecosystem, item.package_name, item.package_version, item.file_path)
                == (ecosystem, name, package_version, path)
                and aid in item.vulnerability_ids
                for item in outcome.findings
            ):
                raise RuntimeError("Expected OSV package and advisory alias not observed")
        if len({item.finding_id for item in outcome.findings}) != len(outcome.findings):
            raise RuntimeError("Unexpected duplicate findings in synthetic OSV report")

        failed_report = root / "failed.json"
        with failed_report.open("wb") as stream:
            failed_process = subprocess.run(
                [*command, "--lockfile", "missing.txt"], cwd=root, stdout=stream,
                stderr=subprocess.PIPE, timeout=60, check=False, env=env,
            )
        failed = read_osv_json(failed_report, exit_code=failed_process.returncode,
                               repository_root=root)
        if failed_process.returncode in (0, 1) or failed.status != ScanStatus.FAILED:
            raise RuntimeError("Missing lockfile incorrectly reported as clean")

        # Replay a genuine clean snapshot rather than assume a package stays
        # advisory-free as the online database changes.
        clean = read_osv_json(ROOT / "tests/fixtures/osv/clean.json", exit_code=0)
        if clean.status != ScanStatus.SUCCESS or clean.findings:
            raise RuntimeError("OSV clean report fixture regression")

    evidence = {
        "scanner_version": pin,
        "positive": {"exit_code": result.returncode, **outcome.to_dict()},
        "failed": {"exit_code": failed_process.returncode, **failed.to_dict()},
        "clean_snapshot": clean.to_dict(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(f"Pinned OSV adapter: {len(outcome.findings)} grouped findings across npm and PyPI;"
          " clean snapshot and failed-lockfile checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--osv-scanner", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_smoke(args.osv_scanner.resolve(), args.output)
