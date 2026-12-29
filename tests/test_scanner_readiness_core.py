"""Scanner installation, integrity and isolated subprocess settings."""

import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import scanner_tools

    return scanner_tools


def test_current_config_validates(tools):
    assert set(tools.config()) == {"platform", *tools.NAMES}


@pytest.mark.parametrize(
    "scanner,key,value",
    [
        ("semgrep", "repository", "unknown/project"),
        ("semgrep", "version", "1.190.0/other"),
        ("semgrep", "distribution", "source"),
        ("semgrep", "wheel_sha256", "not-a-digest"),
        ("osv-scanner", "asset", "../elsewhere"),
        ("osv-scanner", "asset", "/tmp/executable"),
        ("osv-scanner", "asset", "file..name"),
        ("osv-scanner", "archive", 0),
        ("gitleaks", "archive", False),
        ("gitleaks", "sha256", ""),
        ("zizmor", "executable_sha256", None),
        ("zizmor", "extra", "not-reviewed"),
    ],
)
def test_pin_fields_fail_closed(tools, scanner, key, value):
    pins = tools.config()
    pins[scanner][key] = value
    with pytest.raises(ValueError, match="Invalid scanner pin"):
        tools.validate_config(pins)


def test_duplicate_pin_file_rejected(tools, monkeypatch, tmp_path):
    path = tmp_path / "pins.json"
    text = (ROOT / "config/scanner-versions.json").read_text()
    path.write_text(
        text.replace(
            '"platform": "linux-x86_64",', '"platform": "linux-x86_64", "platform": "linux-x86_64",'
        )
    )
    monkeypatch.setattr(tools, "CONFIG", path)
    with pytest.raises(ValueError, match="Invalid scanner pin"):
        tools.config()


def test_native_digest_mismatch_stops_before_execution(tools, monkeypatch, tmp_path):
    pins = tools.config()
    executable = tmp_path / "untrusted"
    executable.write_bytes(b"not the verified binary")
    monkeypatch.setattr(tools, "REPORTS", tmp_path / "reports")
    monkeypatch.setattr(tools, "TOOLS", tmp_path / "tools")
    monkeypatch.setattr(tools, "executable", lambda name: executable)
    observed = []

    def fake_run(command, **_):
        observed.append(command)
        # The Semgrep entry check is mocked; no external process is executed.
        return SimpleNamespace(stdout=pins["semgrep"]["version"], stderr="")

    monkeypatch.setattr(tools, "run", fake_run)
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        tools.verify()
    assert len(observed) == 1


def test_scanner_environment_drops_keys_and_uses_isolated_state(tools, monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "TOOLS", tmp_path / "tools")
    for key in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "SEMGREP_APP_TOKEN",
        "GITLEAKS_CONFIG",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.setenv(key, "synthetic-not-a-secret")
    monkeypatch.setenv("HOME", str(tmp_path / "unrelated_home"))
    env = tools.scanner_environment()
    assert all(
        key not in env
        for key in (
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "SEMGREP_APP_TOKEN",
            "GITLEAKS_CONFIG",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        )
    )
    assert Path(env["HOME"]).is_relative_to(tmp_path / "tools")
    assert Path(env["SEMGREP_SETTINGS_FILE"]).is_relative_to(tmp_path / "tools")
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert not (tmp_path / "unrelated_home").exists()


@pytest.mark.parametrize(
    "data,max_size,matching,success",
    [
        (b"valid", 16, True, True),
        (b"valid", 16, False, False),
        (b"too-large", 4, True, False),
    ],
)
def test_download_size_and_digest_checks(
    tools, monkeypatch, tmp_path, data, max_size, matching, success
):
    monkeypatch.setattr(tools, "_MAX_ASSET", max_size)
    monkeypatch.setattr(tools, "urlopen", lambda *_, **__: io.BytesIO(data))
    expected = hashlib.sha256(data if matching else b"other").hexdigest()
    if success:
        assert (
            tools.download("https://example.invalid/synthetic", tmp_path / "asset", expected)
            == expected
        )
    else:
        with pytest.raises(RuntimeError):
            tools.download("https://example.invalid/synthetic", tmp_path / "asset", expected)


def test_unrelated_json_keys_cannot_become_executable_pins(tools):
    pins = tools.config()
    pins["unexpected"] = json.dumps({"archive": True})
    with pytest.raises(ValueError):
        tools.validate_config(pins)
