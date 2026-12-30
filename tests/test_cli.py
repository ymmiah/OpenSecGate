"""Exercise the installed-style module entry point and checked-in evidence contract."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    ("semgrep", "1.190.0", "sarif", 0, "semgrep"),
    ("osv-scanner", "2.8.1", "json", 1, "osv"),
    ("gitleaks", "8.30.1", "json", 23, "gitleaks"),
    ("zizmor", "1.33.1", "json", 14, "zizmor"),
)


def bundle(parent, positive=()):
    records = []
    for scanner, version, ext, exit_code, folder in SOURCES:
        label = "positive" if scanner in positive else "clean"
        data = (ROOT / "tests" / "fixtures" / folder / f"{label}.{ext}").read_bytes()
        path = f"{folder}.{ext}"
        (parent / path).write_bytes(data)
        records.append(
            {
                "scanner": scanner,
                "version": version,
                "exit_code": exit_code if label == "positive" else 0,
                "sha256": hashlib.sha256(data).hexdigest(),
                "path": path,
            }
        )
    manifest = parent / "bundle.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "as_of": "2026-12-23", "reports": records}),
        encoding="utf-8",
    )
    return manifest


def command(parent, *extra, output=None, manifest=None, policy=None):
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "opensecgate",
            "evaluate",
            "--bundle",
            str(manifest or parent / "bundle.json"),
            "--policy",
            str(policy or ROOT / "policy.yml"),
            "--output",
            str(output or parent / "output"),
            *extra,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def result(parent, expected):
    root = parent / "output"
    data = json.loads((root / "decision.json").read_text(encoding="utf-8"))
    assert data["decision"] == expected
    complete = json.loads((root / "complete.json").read_text(encoding="utf-8"))
    assert complete["decision"] == expected
    assert set(complete["files"]) == {
        "decision.json",
        "report.txt",
        "report.html",
        "report.sarif",
        "summary.md",
        "provenance.json",
    }
    for name, digest in complete["files"].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
    assert "OPENSECGATE_SYNTHETIC_MARKER" not in "".join(
        (root / name).read_text(encoding="utf-8") for name in complete["files"]
    )
    return data


@pytest.mark.parametrize(
    ("positive", "decision", "code"),
    [
        ((), "PASS", 0),
        (("semgrep",), "WARN", 1),
        (("semgrep", "osv-scanner", "gitleaks", "zizmor"), "BLOCK", 2),
    ],
)
def test_cli_real_entrypoint(tmp_path, positive, decision, code):
    manifest = bundle(tmp_path, positive)
    proc = command(tmp_path, manifest=manifest)
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    data = result(tmp_path, decision)
    assert data["input_valid"] is True
    assert data["is_clean"] == (decision == "PASS")
    provenance = json.loads((tmp_path / "output" / "provenance.json").read_text())
    assert provenance["mode"] == "saved_report_replay"
    assert provenance["source_execution_verified"] is False


def test_missing_scanner_is_error_not_clean(tmp_path):
    manifest = bundle(tmp_path)
    data = json.loads(manifest.read_text())
    data["reports"].pop()
    manifest.write_text(json.dumps(data))
    proc = command(tmp_path)
    assert proc.returncode == 3
    report = result(tmp_path, "BLOCK")
    assert report["is_clean"] is False


@pytest.mark.parametrize(
    "mode",
    [
        "digest",
        "traversal",
        "unknown_scanner",
        "duplicate_key",
        "boolean_version",
        "symlink",
        "unknown_field",
    ],
)
def test_malformed_input_is_error(tmp_path, mode):
    manifest = bundle(tmp_path)
    data = json.loads(manifest.read_text())
    entry = data["reports"][0]
    if mode == "digest":
        entry["sha256"] = "0" * 64
    elif mode == "traversal":
        entry["path"] = "../outside.sarif"
    elif mode == "unknown_scanner":
        entry["scanner"] = "unsafe-scanner"
    elif mode == "boolean_version":
        data["schema_version"] = True
    elif mode == "symlink":
        link = tmp_path / "link.sarif"
        link.symlink_to(tmp_path / entry["path"])
        entry["path"] = link.name
    elif mode == "unknown_field":
        data["arbitrary_command"] = "SECRET_DO_NOT_ECHO"
    raw = json.dumps(data)
    if mode == "duplicate_key":
        raw = raw.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1')
    manifest.write_text(raw)
    proc = command(tmp_path)
    assert proc.returncode == 3
    assert "SECRET_DO_NOT_ECHO" not in proc.stdout + proc.stderr
    assert result(tmp_path, "BLOCK")["input_valid"] is False


def test_hardlinked_replay_reports_cannot_claim_two_scanners(tmp_path):
    manifest = bundle(tmp_path)
    data = json.loads(manifest.read_text())
    left, right = data["reports"][2:]
    (tmp_path / right["path"]).unlink()
    (tmp_path / right["path"]).hardlink_to(tmp_path / left["path"])
    right["sha256"] = left["sha256"]
    manifest.write_text(json.dumps(data))
    assert command(tmp_path).returncode == 3
    assert not result(tmp_path, "BLOCK")["input_valid"]


def test_context_mismatched_date_is_invalid(tmp_path):
    bundle(tmp_path)
    ctx = tmp_path / "context.json"
    ctx.write_text('{"schema_version":1,"as_of":"2026-01-01"}')
    assert command(tmp_path, "--context", str(ctx)).returncode == 3
    result(tmp_path, "BLOCK")


def test_invalid_policy_and_report_destination(tmp_path):
    bundle(tmp_path)
    policy = tmp_path / "bad-policy.yml"
    policy.write_text("schema_version: 1\nschema_version: 1\n")
    assert command(tmp_path, policy=policy).returncode == 3
    result(tmp_path, "BLOCK")
    before = (tmp_path / "output" / "complete.json").read_bytes()
    assert command(tmp_path).returncode == 3
    assert (tmp_path / "output" / "complete.json").read_bytes() == before


def test_scan_rejects_output_inside_project_without_writing(tmp_path):
    project = tmp_path / "target"
    project.mkdir()
    dest = project / "results"
    args = [
        sys.executable,
        "-m",
        "opensecgate",
        "scan",
        "--project",
        str(project),
        "--policy",
        str(ROOT / "policy.yml"),
        "--output",
        str(dest),
        "--tools",
        str(tmp_path),
        "--pins",
        str(tmp_path / "pins"),
        "--semgrep-rules",
        str(tmp_path / "rules"),
        "--gitleaks-config",
        str(tmp_path / "config"),
        "--authorised",
    ]
    proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=30, check=False)
    assert proc.returncode == 3
    assert not dest.exists()


def test_context_secret_location_blocks_below_threshold(tmp_path):
    bundle(tmp_path, ("gitleaks",))
    context = tmp_path / "context.json"
    context.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "as_of": "2026-12-23",
                "secret_rules": {"application_paths": ["example.txt"]},
            }
        )
    )
    assert command(tmp_path, "--context", str(context)).returncode == 2
    report = result(tmp_path, "BLOCK")
    assert any(
        reason["code"] == "LIVE_SECRET_BLOCK"
        for finding in report["findings"]
        for reason in finding["reasons"]
    )


def test_context_path_traversal_fails_closed(tmp_path):
    bundle(tmp_path, ("osv-scanner",))
    context = tmp_path / "context.json"
    context.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "as_of": "2026-12-23",
                "npm_lockfiles": {"package-lock.json": "../outside.json"},
            }
        )
    )
    assert command(tmp_path, "--context", str(context)).returncode == 3
    assert result(tmp_path, "BLOCK")["input_valid"] is False
