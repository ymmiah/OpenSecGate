"""Installation and readiness checks for pinned upstream scanners.

Only synthetic inputs are scanned. No OpenSecGate adapter or policy is invoked.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config/scanner-versions.json"
TOOLS = ROOT / ".scanner-tools"
BIN = TOOLS / "bin"
REPORTS = ROOT / "reports/scanners"
NAMES = ("semgrep", "osv-scanner", "gitleaks", "zizmor")
_MAX_CONFIG = 64 * 1024
_MAX_ASSET = 512 * 1024 * 1024
_REPOSITORIES = {
    "semgrep": "semgrep/semgrep",
    "osv-scanner": "google/osv-scanner",
    "gitleaks": "gitleaks/gitleaks",
    "zizmor": "zizmorcore/zizmor",
}
_VERSION = re.compile(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}")
_HASH = re.compile(r"[a-f0-9]{64}")
_ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate scanner pin field")
        result[key] = value
    return result


def _valid_string(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def validate_config(pins):
    """Reject invalid or ambiguous pins before downloading or executing tools."""
    invalid = "Invalid scanner pin configuration"
    if (
        type(pins) is not dict
        or set(pins) != {"platform", *NAMES}
        or pins["platform"] != "linux-x86_64"
    ):
        raise ValueError(invalid)
    for name in NAMES:
        pin = pins[name]
        if (
            type(pin) is not dict
            or pin.get("repository") != _REPOSITORIES[name]
            or not _valid_string(pin.get("version"), _VERSION)
        ):
            raise ValueError(invalid)
        if name == "semgrep":
            if (
                set(pin) != {"version", "repository", "distribution", "wheel_sha256"}
                or pin["distribution"] != "pypi-wheel"
                or not _valid_string(pin["wheel_sha256"], _HASH)
            ):
                raise ValueError(invalid)
        else:
            archive = name != "osv-scanner"
            fields = {"version", "repository", "asset", "sha256", "archive"}
            if archive:
                fields.add("executable_sha256")
            if (
                set(pin) != fields
                or pin["archive"] is not archive
                or not _valid_string(pin["asset"], _ASSET)
                or ".." in pin["asset"]
                or not _valid_string(pin["sha256"], _HASH)
                or (archive and not _valid_string(pin["executable_sha256"], _HASH))
            ):
                raise ValueError(invalid)
    return pins


def config():
    try:
        if not stat.S_ISREG(CONFIG.stat().st_mode):
            raise ValueError("Invalid scanner pin file")
        with CONFIG.open("rb") as stream:
            payload = stream.read(_MAX_CONFIG + 1)
        if len(payload) > _MAX_CONFIG:
            raise ValueError("Scanner pin file too large")
        return validate_config(json.loads(payload, object_pairs_hook=_unique_object))
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        raise ValueError("Invalid scanner pin configuration") from None


def scanner_environment():
    """Use only basic process settings and isolated scanner state, never user keys."""
    inherited = (
        "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    )
    state = TOOLS / "state"
    for name in ("home", "config", "cache"):
        (state / name).mkdir(parents=True, exist_ok=True)
    env = {key: os.environ[key] for key in inherited if key in os.environ}
    env.update(
        HOME=str(state / "home"),
        XDG_CONFIG_HOME=str(state / "config"),
        XDG_CACHE_HOME=str(state / "cache"),
        SEMGREP_SETTINGS_FILE=str(state / "config" / "semgrep-settings.yml"),
        SEMGREP_SEND_METRICS="off",
    )
    return env


def _native_digest(path, expected):
    if not path.is_file():
        raise RuntimeError("Pinned executable is missing")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise RuntimeError("Pinned executable SHA-256 mismatch; execution stopped")
    return actual


def fetch_json(url):
    headers = {"User-Agent": "OpenSecGate-readiness"}
    if url.startswith("https://api.github.com/repos/"):
        token = os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        headers["Accept"] = "application/vnd.github+json"
    request = Request(url, headers=headers)
    with urlopen(request, timeout=45) as response:
        return json.load(response)


def download(url, destination, expected):
    request = Request(url, headers={"User-Agent": "OpenSecGate-readiness"})
    with urlopen(request, timeout=120) as response, destination.open("wb") as stream:
        total = 0
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > _MAX_ASSET:
                raise RuntimeError("Scanner artifact exceeds download limit")
            stream.write(chunk)
    with destination.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise RuntimeError("Artifact SHA-256 mismatch; installation stopped")
    return actual


def run(command, *, expected=(0,), timeout=120, cwd=ROOT, env=None):
    result = subprocess.run(
        [str(part) for part in command], cwd=cwd, text=True, capture_output=True,
        timeout=timeout, check=False, env=env,
    )
    if result.returncode not in expected:
        raise RuntimeError(f"{Path(command[0]).name} exited {result.returncode}")
    return result


def pip(venv_python, *args):
    return run([venv_python, "-m", "pip", "--isolated", *args], timeout=300)


def install():
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        raise RuntimeError("Scanner readiness currently supports Linux x86-64 only")
    pins = config()
    BIN.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory() as scratch:
        temp = Path(scratch)
        for name in NAMES[1:]:
            pin = pins[name]
            url = (
                f"https://github.com/{pin['repository']}/releases/download/"
                f"v{pin['version']}/{pin['asset']}"
            )
            asset = temp / pin["asset"]
            digest = download(url, asset, pin["sha256"])
            target = BIN / name
            if pin["archive"]:
                with tarfile.open(asset, "r:gz") as archive:
                    matches = [
                        item for item in archive.getmembers()
                        if item.isfile() and Path(item.name).name == name
                    ]
                    if len(matches) != 1:
                        raise RuntimeError(f"Unexpected archive layout for {name}")
                    source = archive.extractfile(matches[0])
                    if source is None:
                        raise RuntimeError(f"Missing executable for {name}")
                    with source, target.open("wb") as output:
                        shutil.copyfileobj(source, output)
            else:
                shutil.copyfile(asset, target)
            executable_digest = _native_digest(
                target, pin.get("executable_sha256", pin["sha256"])
            )
            target.chmod(0o755)
            records[name] = {
                "version": pin["version"], "sha256": digest,
                "executable_sha256": executable_digest, "source": url,
            }
        pin = pins["semgrep"]
        version = pin["version"]
        # Resolve the wheel for this interpreter, then match its digest against
        # official version-specific PyPI metadata before installation.
        venv = TOOLS / "semgrep-venv"
        run([sys.executable, "-m", "venv", venv], timeout=180)
        python = venv / "bin/python"
        pip(python, "download", "--no-deps", "--only-binary=:all:",
            "--index-url", "https://pypi.org/simple", "--dest", temp, f"semgrep=={version}")
        wheels = list(temp.glob("semgrep-*.whl"))
        if len(wheels) != 1:
            raise RuntimeError("Expected exactly one Semgrep wheel")
        wheel = wheels[0]
        metadata = fetch_json(f"https://pypi.org/pypi/semgrep/{version}/json")
        matches = [item for item in metadata["urls"] if item["filename"] == wheel.name]
        with wheel.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if (
            len(matches) != 1
            or digest != matches[0]["digests"]["sha256"]
            or digest != pin["wheel_sha256"]
        ):
            raise RuntimeError("Semgrep wheel digest does not match project pin and PyPI metadata")
        pip(python, "install", "--only-binary=:all:", "--index-url",
            "https://pypi.org/simple", wheel)
        pip(python, "check")
        (REPORTS / "semgrep-environment.txt").write_text(
            pip(python, "freeze").stdout, encoding="utf-8"
        )
        records["semgrep"] = {
            "version": version, "sha256": digest, "source": matches[0]["url"],
            "integrity": "project pin and version-specific PyPI metadata",
        }
    (REPORTS / "installation.json").write_text(json.dumps(records, indent=2) + "\n")
    print("All four scanner installations completed.")


def executable(name):
    return TOOLS / "semgrep-venv/bin/semgrep" if name == "semgrep" else BIN / name


def verify():
    REPORTS.mkdir(parents=True, exist_ok=True)
    pins = config()
    versions = {}
    env = scanner_environment()
    for name in NAMES:
        pin = pins[name]
        if name != "semgrep":
            _native_digest(executable(name), pin.get("executable_sha256", pin["sha256"]))
        flag = "version" if name == "gitleaks" else "--version"
        result = run([executable(name), flag], timeout=60, env=env)
        output = (result.stdout + result.stderr).strip().splitlines()
        version = pin["version"]
        expected = {
            "semgrep": version, "osv-scanner": f"osv-scanner version: {version}",
            "gitleaks": version, "zizmor": f"zizmor {version}",
        }[name]
        if expected not in output:
            raise RuntimeError(f"Unexpected version for {name}; expected {version}")
        versions[name] = version
        print(f"{name}: {version} verified")
    (REPORTS / "versions.json").write_text(json.dumps(versions, indent=2) + "\n")


def smoke():
    """Run controlled scanner inputs; never install the vulnerable dependency."""
    REPORTS.mkdir(parents=True, exist_ok=True)
    results = {}
    env = scanner_environment()
    with tempfile.TemporaryDirectory() as scratch:
        temp = Path(scratch)
        code = temp / "code"
        code.mkdir()
        (code / "example.py").write_text('print("opensecgate-smoke")\n')
        rules = temp / "rules.yml"
        rules.write_text(
            "rules:\n  - id: opensecgate-smoke\n"
            "    languages: [python]\n    message: Synthetic readiness finding\n"
            "    severity: WARNING\n    pattern: print(...)\n"
        )
        scan = run([
            executable("semgrep"), "scan", "--config", rules, "--metrics=off",
            "--disable-version-check", "--json", code,
        ], env=env)
        report = json.loads(scan.stdout)
        if report.get("errors") or not any(
            item.get("check_id", "").endswith("opensecgate-smoke")
            for item in report.get("results", [])
        ):
            raise RuntimeError("Semgrep synthetic finding not observed")
        results["semgrep"] = "Synthetic rule finding observed"

        # OSV queries the public advisory database for a synthetic requirements
        # file only. This package is never installed or executed.
        requirements = temp / "requirements.txt"
        requirements.write_text("requests==2.19.0\n")
        scan = run([
            executable("osv-scanner"), "scan", "source", "--format", "json",
            "--no-resolve", "--all-vulns", "--lockfile", requirements,
        ], expected=(0, 1), timeout=180, env=env)
        report = json.loads(scan.stdout)
        if not any(
            package.get("vulnerabilities")
            for source in report.get("results", [])
            for package in source.get("packages", [])
        ):
            raise RuntimeError("OSV expected advisory evidence not observed")
        results["osv-scanner"] = "Public advisory returned for synthetic requirements"

        # A custom rule recognises only a deliberately non-credential marker.
        secrets = temp / "secrets"
        secrets.mkdir()
        (secrets / "example.txt").write_text("OPENSECGATE_SYNTHETIC_MARKER\n")
        rule = temp / "gitleaks.toml"
        rule.write_text(
            'title = "Synthetic readiness rule"\n[[rules]]\n'
            'id = "opensecgate-smoke"\ndescription = "Synthetic marker"\n'
            "regex = '''OPENSECGATE_SYNTHETIC_MARKER'''\n"
        )
        destination = temp / "gitleaks.json"
        run([
            executable("gitleaks"), "dir", secrets, "--config", rule,
            "--redact=100", "--exit-code=23", "--report-format=json",
            "--report-path", destination,
        ], expected=(23,), env=env)
        report = json.loads(destination.read_text())
        if not any(item.get("RuleID") == "opensecgate-smoke" for item in report) or any(
            item.get("Secret") != "REDACTED" or item.get("Match") != "REDACTED"
            for item in report
        ):
            raise RuntimeError("Gitleaks synthetic finding not observed")
        results["gitleaks"] = "Synthetic marker detected; raw report discarded"

        # This workflow is temporary scan data, not an executable workflow.
        workflow_dir = temp / ".github/workflows"
        workflow_dir.mkdir(parents=True)
        workflow = workflow_dir / "smoke.yml"
        workflow.write_text(
            "name: Synthetic scanner input\non: [push]\npermissions: write-all\n"
            "jobs:\n  test:\n    runs-on: ubuntu-24.04\n"
            "    steps:\n      - uses: actions/checkout@v4\n      - run: echo smoke\n"
        )
        scan = run([
            executable("zizmor"), "--offline", "--strict-collection", "--no-config",
            "--no-exit-codes", "--format=json-v1", workflow,
        ], env=env)
        report = json.loads(scan.stdout)
        if not isinstance(report, list) or not report:
            raise RuntimeError("zizmor synthetic workflow finding not observed")
        results["zizmor"] = "Offline workflow audit finding observed"

        # All executables must reject an invalid CLI option. This tests command
        # failure propagation, not the future adapters' report-error semantics.
        for name in NAMES:
            # CLI usage errors are tool-specific. Require a nonzero exit and
            # an explicit usage diagnostic; do not accept a signal or crash.
            result = run(
                [executable(name), "--opensecgate-invalid-option"],
                expected=range(1, 256), env=env,
            )
            diagnostic = result.stdout + result.stderr
            if not re.search(
                r"unknown|unexpected|unrecognized|invalid|flag|argument|usage",
                diagnostic, re.IGNORECASE,
            ):
                raise RuntimeError(f"{name}: missing invalid-option diagnostic")
            results[f"{name}_negative"] = f"Invalid option rejected (exit {result.returncode})"
        results["negative_check"] = "All four rejected an invalid CLI option"
    (REPORTS / "smoke.json").write_text(json.dumps(results, indent=2) + "\n")
    for name, result in results.items():
        print(f"{name}: {result}")


def monitor():
    pins = config()
    REPORTS.mkdir(parents=True, exist_ok=True)
    report = {}
    changed = False
    for name in NAMES:
        pin = pins[name]
        release = fetch_json(f"https://api.github.com/repos/{pin['repository']}/releases/latest")
        latest = release["tag_name"].removeprefix("v")
        changed |= latest != pin["version"]
        report[name] = {"pinned": pin["version"], "latest": latest, "url": release["html_url"]}
        print(f"{name}: pinned {pin['version']}; latest {latest}")
    (REPORTS / "release-review.json").write_text(json.dumps(report, indent=2) + "\n")
    if changed:
        raise RuntimeError("Upstream release changed; review versions and hashes manually")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("install", "verify", "smoke", "monitor"))
    args = parser.parse_args()
    {"install": install, "verify": verify, "smoke": smoke, "monitor": monitor}[args.command]()
