"""Prepare separate local consumer fixtures. Deliberately no external target or upload."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNERS = (
    ("semgrep", "semgrep", "sarif", "1.190.0", 0),
    ("osv", "osv-scanner", "json", "2.8.1", 1),
    ("gitleaks", "gitleaks", "json", "8.30.1", 23),
    ("zizmor", "zizmor", "json", "1.33.1", 14),
)


def prepare(root: Path, consumer: Path):
    root.mkdir(mode=0o700)
    consumer.mkdir(mode=0o700)
    for name, positives in (
        ("clean", ()),
        ("warn", ("semgrep",)),
        ("block", ("semgrep", "osv-scanner", "gitleaks", "zizmor")),
        ("invalid", ()),
    ):
        directory = root / name
        directory.mkdir()
        reports = []
        for folder, scanner, suffix, version, code in SCANNERS:
            label = "positive" if scanner in positives else "clean"
            data = (ROOT / "tests" / "fixtures" / folder / f"{label}.{suffix}").read_bytes()
            filename = f"{folder}.{suffix}"
            (directory / filename).write_bytes(data)
            reports.append(
                {
                    "scanner": scanner,
                    "version": version,
                    "exit_code": code if label == "positive" else 0,
                    "path": filename,
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        if name == "invalid":
            reports[0]["sha256"] = "0" * 64
        (directory / "bundle.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "as_of": "2026-12-23",
                    "reports": reports,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    (root / "semgrep.yml").write_text(
        "rules:\n  - id: opensecgate-synthetic-print\n    languages: [python]\n"
        "    message: Synthetic finding for the adapter.\n    severity: WARNING\n"
        "    pattern: print(...)\n",
        encoding="utf-8",
    )
    (root / "gitleaks.toml").write_text(
        "title = 'OpenSecGate synthetic fixture'\n[[rules]]\n"
        "id = 'opensecgate-synthetic-marker'\n"
        "description = 'Synthetic non-credential marker'\n"
        "regex = '''OPENSECGATE_SYNTHETIC_MARKER'''\n",
        encoding="utf-8",
    )
    (consumer / "example.py").write_text("print('synthetic only')\n", encoding="utf-8")
    (consumer / "example.txt").write_text("OPENSECGATE_SYNTHETIC_MARKER\n", encoding="utf-8")
    (consumer / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    workflows = consumer / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "synthetic.yml").write_text(
        "name: Synthetic unexecuted workflow\non: push\njobs:\n"
        "  local-demo:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["git", "init", "--quiet", "--template=", str(consumer)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    subprocess.run(["git", "-C", str(consumer), "add", "."], check=True, timeout=30)
    subprocess.run(
        [
            "git",
            "-C",
            str(consumer),
            "-c",
            "user.name=OpenSecGate fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--quiet",
            "-m",
            "Synthetic fixture only",
        ],
        check=True,
        timeout=30,
    )
    print("Prepared four saved replay manifests and a separate local static-scan fixture.")
    print("No target workflow or dependency is installed or executed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--consumer", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output, args.consumer)


if __name__ == "__main__":
    main()
