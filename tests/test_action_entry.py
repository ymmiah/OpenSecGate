"""Exercise the composite action's local Python boundary on a separate consumer."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_cli import bundle

ROOT = Path(__file__).resolve().parents[1]


def environment(tmp_path, project, manifest, mode="evaluate"):
    temp = tmp_path / "runner"
    temp.mkdir()
    output = tmp_path / "outputs"
    summary = tmp_path / "summary"
    return {
        **os.environ,
        "ACTION_PATH": str(ROOT),
        "GITHUB_WORKSPACE": str(project),
        "RUNNER_TEMP": str(temp),
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
        "OSG_MODE": mode,
        "OSG_AUTHORISED": "false",
        "OSG_BUNDLE": str(manifest),
        "OSG_CONTEXT": "",
        "OSG_PROJECT": ".",
        "OSG_ALLOW_OSV_NETWORK": "false",
    }


@pytest.mark.parametrize(
    ("positive", "expected", "exit_code"),
    [
        ((), "PASS", "0"),
        (("semgrep",), "WARN", "1"),
        (("zizmor",), "BLOCK", "2"),
    ],
)
def test_action_publishes_reviewed_results_from_separate_consumer(
    tmp_path, positive, expected, exit_code
):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    manifest = bundle(evidence, positive)
    project = tmp_path / "consumer"
    project.mkdir()
    # The caller's project must not shadow the installed CLI package.
    fake = project / "opensecgate"
    fake.mkdir()
    (fake / "__init__.py").write_text("raise RuntimeError('UNTRUSTED_PACKAGE_EXECUTED')")
    (fake / "__main__.py").write_text("raise RuntimeError('UNTRUSTED_PACKAGE_EXECUTED')")
    env = environment(tmp_path, project, manifest)
    proc = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts" / "action_entry.py")],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "UNTRUSTED_PACKAGE_EXECUTED" not in proc.stdout + proc.stderr
    outputs = dict(
        line.split("=", 1) for line in Path(env["GITHUB_OUTPUT"]).read_text().splitlines()
    )
    assert outputs["decision"] == expected
    assert outputs["exit_code"] == exit_code
    assert outputs["mode"] == "evaluate"
    assert Path(outputs["reports"]).is_relative_to(Path(env["RUNNER_TEMP"]))
    assert (
        json.loads((Path(outputs["reports"]) / "complete.json").read_text())["decision"] == expected
    )
    assert "saved replay" in Path(env["GITHUB_STEP_SUMMARY"]).read_text()


def test_action_fail_closed_without_authorisation(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    project = tmp_path / "consumer"
    project.mkdir()
    env = environment(tmp_path, project, bundle(evidence), mode="scan")
    proc = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts" / "action_entry.py")],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    outputs = dict(
        line.split("=", 1) for line in Path(env["GITHUB_OUTPUT"]).read_text().splitlines()
    )
    assert outputs == {"decision": "BLOCK", "exit_code": "3", "mode": "scan"}
    assert list(project.iterdir()) == []


def test_action_invalid_manifest_publishes_error_report(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    manifest = bundle(evidence)
    manifest.write_text("not JSON")
    project = tmp_path / "consumer"
    project.mkdir()
    env = environment(tmp_path, project, manifest)
    proc = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts" / "action_entry.py")],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    outputs = dict(
        line.split("=", 1) for line in Path(env["GITHUB_OUTPUT"]).read_text().splitlines()
    )
    assert outputs["decision"] == "BLOCK" and outputs["exit_code"] == "3"
    assert (Path(outputs["reports"]) / "complete.json").exists()


def test_tampered_report_cannot_publish_pass(tmp_path):
    import runpy

    from test_cli import command

    bundle(tmp_path)
    assert command(tmp_path).returncode == 0
    verified_report = runpy.run_path(str(ROOT / "scripts" / "action_entry.py"))["verified_report"]
    output = tmp_path / "output"
    assert verified_report(output, 0) == ("PASS", 0, True)
    (output / "summary.md").write_text("changed after publication")
    assert verified_report(output, 0) == ("BLOCK", 3, False)


def test_hash_consistent_minimal_fake_pass_is_rejected(tmp_path):
    import hashlib
    import runpy

    from test_cli import command

    bundle(tmp_path)
    assert command(tmp_path).returncode == 0
    output = tmp_path / "output"
    verified_report = runpy.run_path(str(ROOT / "scripts" / "action_entry.py"))["verified_report"]
    assert verified_report(output, 0, "scan") == ("BLOCK", 3, False)
    fake = {"decision": "PASS", "input_valid": True, "scan_status": "SUCCESS"}
    decision = output / "decision.json"
    decision.write_text(json.dumps(fake))
    marker = output / "complete.json"
    data = json.loads(marker.read_text())
    data["files"]["decision.json"] = hashlib.sha256(decision.read_bytes()).hexdigest()
    marker.write_text(json.dumps(data))
    assert verified_report(output, 0, "evaluate") == ("BLOCK", 3, False)


def test_forged_context_completeness_is_rejected_even_with_rehashed_marker(tmp_path):
    import hashlib
    import runpy

    from test_cli import command

    bundle(tmp_path)
    assert command(tmp_path).returncode == 0
    output = tmp_path / "output"
    verified = runpy.run_path(str(ROOT / "scripts" / "action_entry.py"))["verified_report"]
    assert verified(output, 0) == ("PASS", 0, True)
    report_file = output / "decision.json"
    data = json.loads(report_file.read_text())
    data["context_coverage"]["exploitation"]["KNOWN"] = 99
    report_file.write_text(json.dumps(data))
    marker = output / "complete.json"
    marker_data = json.loads(marker.read_text())
    marker_data["files"]["decision.json"] = hashlib.sha256(report_file.read_bytes()).hexdigest()
    marker.write_text(json.dumps(marker_data))
    assert verified(output, 0) == ("BLOCK", 3, False)
