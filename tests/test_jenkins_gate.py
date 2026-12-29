"""Run the installed CLI on saved fixture reports and exercise the Jenkins input gate."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "scripts/jenkins_gate.py"


@pytest.fixture(scope="module")
def fixture_data(tmp_path_factory):
    base = tmp_path_factory.mktemp("jenkins-test")
    fixtures, consumer = base / "fixtures", base / "consumer"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/stage5_demo.py"),
            "--output",
            str(fixtures),
            "--consumer",
            str(consumer),
        ],
        check=True,
        capture_output=True,
    )
    return fixtures, consumer


def execute(tmp_path, **data):
    env = {
        **os.environ,
        "TMPDIR": str(tmp_path),
        "TEMP": str(tmp_path),
        "TMP": str(tmp_path),
        "OSG_MODE": "",
        "OSG_BUNDLE": "",
        "OSG_PROJECT": "",
        "OSG_AUTHORISED": "false",
        "OSG_ALLOW_OSV_NETWORK": "false",
        **data,
    }
    return subprocess.run(
        [sys.executable, "-I", str(ENTRY)],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize(
    "name,decision,code",
    [
        ("clean", "PASS", 0),
        ("warn", "WARN", 1),
        ("block", "BLOCK", 2),
        ("invalid", "BLOCK", 3),
    ],
)
def test_real_cli_exit_and_verified_reports(tmp_path, fixture_data, name, decision, code):
    fixtures, _ = fixture_data
    result = execute(tmp_path, OSG_MODE="evaluate", OSG_BUNDLE=str(fixtures / name / "bundle.json"))
    assert result.returncode == code
    assert f"OpenSecGate {decision} (exit {code})" in result.stdout
    assert "reports verified: True" in result.stdout
    assert result.stderr == ""
    assert len(list(tmp_path.glob("osg-jenkins-report-*/reports/complete.json"))) == 1
    assert str(fixtures) not in result.stdout


@pytest.mark.parametrize(
    "data",
    [
        {"OSG_MODE": "scan", "OSG_AUTHORISED": "false"},
        {"OSG_MODE": "evaluate", "OSG_BUNDLE": "missing\ncustom secret"},
        {"OSG_MODE": "evaluate", "OSG_ALLOW_OSV_NETWORK": "true"},
        {"OSG_MODE": "arbitrary"},
    ],
)
def test_invalid_input_fails_closed_and_is_not_echoed(tmp_path, data):
    result = execute(tmp_path, **data)
    assert result.returncode == 3
    assert "OpenSecGate BLOCK (exit 3)" in result.stdout
    assert "reports verified: False" in result.stdout
    assert "custom secret" not in result.stdout
    assert not list(tmp_path.glob("osg-jenkins-report-*"))


def test_target_cannot_be_trusted_checkout(tmp_path):
    result = execute(
        tmp_path,
        OSG_MODE="scan",
        OSG_AUTHORISED="true",
        OSG_PROJECT=str(ROOT),
    )
    assert result.returncode == 3
    assert "reports verified: False" in result.stdout


def test_cli_does_not_inherit_jenkins_secrets(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("test_jenkins_gate_module", ENTRY)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    env = {
        "PATH": "/usr/bin",
        "LANG": "C",
        "JENKINS_TOKEN": "synthetic-private-value",
        "GITHUB_TOKEN": "synthetic-private-value",
        "HTTPS_PROXY": "https://example.invalid",
        "OSG_BUNDLE": "unrelated-input",
        "PYTHONPATH": "untrusted",
        "HOME": "/untrusted",
    }
    result = gate._cli_environment(env, str(tmp_path))
    assert result == {
        "PATH": "/usr/bin",
        "LANG": "C",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "TEMP": str(tmp_path),
        "TMP": str(tmp_path),
    }


def _gate_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("test_jenkins_gate_module", ENTRY)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


@pytest.mark.parametrize("online", ["false", "true"])
def test_scan_network_permission_and_transport_without_network(
    tmp_path, fixture_data, monkeypatch, online
):
    fixtures, consumer = fixture_data
    tools = tmp_path / "verified-tools"
    tools.mkdir()
    gate = _gate_module()
    for key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "https://example.invalid:1234")
    monkeypatch.setenv("JENKINS_TOKEN", "synthetic-private-value")
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"] = args
        seen["env"] = kwargs["env"]
        return subprocess.CompletedProcess(args, 3)

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    assert (
        gate.run(
            {
                "OSG_MODE": "scan",
                "OSG_AUTHORISED": "true",
                "OSG_PROJECT": str(consumer),
                "OSG_ALLOW_OSV_NETWORK": online,
                "OSG_SEMGREP_RULES": str(fixtures / "semgrep.yml"),
                "OSG_GITLEAKS_CONFIG": str(fixtures / "gitleaks.toml"),
                "OSG_TRUSTED_SCANNERS": str(tools),
            }
        )
        == 3
    )
    assert ("--allow-osv-network" in seen["args"]) == (online == "true")
    assert ("HTTPS_PROXY" in seen["env"]) == (online == "true")
    assert "JENKINS_TOKEN" not in seen["env"]


def test_online_transport_rejects_credentials_without_network(tmp_path, fixture_data, monkeypatch):
    fixtures, consumer = fixture_data
    gate = _gate_module()
    monkeypatch.setenv(
        "HTTPS_PROXY", "http://synthetic-user:synthetic-password@example.invalid:1234"
    )

    def fail_if_called(*args, **kwargs):
        pytest.fail("CLI must not run with invalid transport")

    monkeypatch.setattr(gate.subprocess, "run", fail_if_called)
    assert (
        gate.run(
            {
                "OSG_MODE": "scan",
                "OSG_AUTHORISED": "true",
                "OSG_PROJECT": str(consumer),
                "OSG_ALLOW_OSV_NETWORK": "true",
                "OSG_SEMGREP_RULES": str(fixtures / "semgrep.yml"),
                "OSG_GITLEAKS_CONFIG": str(fixtures / "gitleaks.toml"),
            }
        )
        == 3
    )


@pytest.mark.parametrize("timeout", ["0", "301", "1e2", "12;echo unsafe", ""])
def test_invalid_scanner_timeout_fails_closed(tmp_path, fixture_data, timeout):
    fixtures, _ = fixture_data
    result = execute(
        tmp_path,
        OSG_MODE="evaluate",
        OSG_BUNDLE=str(fixtures / "clean/bundle.json"),
        OSG_TIMEOUT=timeout,
    )
    assert result.returncode == 3
    assert "reports verified: False" in result.stdout
    assert "echo unsafe" not in result.stdout


def test_explicit_context_uses_existing_cli_and_date(tmp_path, fixture_data):
    fixtures, _ = fixture_data
    context = tmp_path / "context.json"
    context.write_text('{"schema_version":1,"as_of":"2026-12-23"}')
    result = execute(
        tmp_path,
        OSG_MODE="evaluate",
        OSG_BUNDLE=str(fixtures / "clean/bundle.json"),
        OSG_CONTEXT=str(context),
    )
    assert result.returncode == 0
    assert "reports verified: True" in result.stdout


def test_replay_cannot_override_bundle_date(tmp_path, fixture_data):
    fixtures, _ = fixture_data
    result = execute(
        tmp_path,
        OSG_MODE="evaluate",
        OSG_BUNDLE=str(fixtures / "clean/bundle.json"),
        OSG_AS_OF="2026-12-29",
    )
    assert result.returncode == 3
    assert "reports verified: False" in result.stdout


def test_scan_date_timeout_context_are_explicit_arguments(tmp_path, fixture_data, monkeypatch):
    fixtures, consumer = fixture_data
    gate = _gate_module()
    context = tmp_path / "context.json"
    context.write_text('{"schema_version":1,"as_of":"2026-12-23"}')
    seen = {}

    def fake_run(args, **kwargs):
        seen["args"] = args
        seen["timeout"] = kwargs["timeout"]
        return subprocess.CompletedProcess(args, 3)

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    assert (
        gate.run(
            {
                "OSG_MODE": "scan",
                "OSG_AUTHORISED": "true",
                "OSG_PROJECT": str(consumer),
                "OSG_SEMGREP_RULES": str(fixtures / "semgrep.yml"),
                "OSG_GITLEAKS_CONFIG": str(fixtures / "gitleaks.toml"),
                "OSG_CONTEXT": str(context),
                "OSG_AS_OF": "2026-12-23",
                "OSG_TIMEOUT": "300",
            }
        )
        == 3
    )
    for flag, value in (
        ("--context", str(context)),
        ("--as-of", "2026-12-23"),
        ("--timeout", "300"),
    ):
        assert seen["args"][seen["args"].index(flag) + 1] == value
    assert seen["timeout"] > 4 * 300
    assert "--allow-osv-network" not in seen["args"]
