"""Regression tests for Stage 5's bounded, local scanner execution contract."""

import hashlib
import json
import os
import sys
import zipfile
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from opensecgate import runner
from opensecgate.decision import Decision, evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.models import Scanner, ScanStatus
from opensecgate.policy import load_policy
from opensecgate.runner import RunnerInputError, run_scanners

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"
RULES = (
    "rules:\n"
    "  - id: synthetic-print\n"
    "    languages: [python]\n"
    "    message: Synthetic finding\n"
    "    severity: WARNING\n"
    "    pattern: print(...)\n"
)
CONFIG = 'title = "Trusted test"\n[extend]\nuseDefault = true\n'
WORKFLOW = (
    "name: Synthetic\non: [push]\npermissions: {}\njobs:\n  test:\n"
    "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo fixture\n"
)


@pytest.fixture
def controlled(tmp_path):
    target = tmp_path / "source"
    workflows = target / ".github/workflows"
    workflows.mkdir(parents=True)
    (target / "app.py").write_text("value = 1\n")
    (target / "requirements.txt").write_text("requests==2.19.0\n")
    (workflows / "sample.yml").write_text(WORKFLOW)
    cache = tmp_path / "tools/osv-db-cache"
    records = {}
    for ecosystem in ("PyPI", "npm"):
        archive = cache / "osv-scalibr" / ecosystem / "all.zip"
        archive.parent.mkdir(parents=True)
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("synthetic.json", "{}")
        data = archive.read_bytes()
        records[ecosystem] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                              "source_date": "2026-12-29"}
    (cache / "manifest.json").write_text(json.dumps({"schema_version": 1, "databases": records}))
    rules, config = tmp_path / "rules.yml", tmp_path / "gitleaks.toml"
    rules.write_text(RULES)
    config.write_text(CONFIG)
    return target, {
        "tools_root": tmp_path / "tools",
        "pin_manifest": ROOT / "config/scanner-versions.json",
        "semgrep_rules": rules,
        "gitleaks_config": config,
        "authorized": True,
    }


def _gate(report):
    return evaluate_report(
        enrich_report(report, inputs=ContextInputs(as_of=date(2026, 12, 29))),
        load_policy(ROOT / "policy.yml"),
    )


@pytest.mark.parametrize("authorized", [False, None, 1, "yes"])
def test_rejects_missing_authorisation_before_scanning(controlled, authorized):
    target, options = controlled
    with pytest.raises(RunnerInputError, match="authorisation"):
        run_scanners(target, **{**options, "authorized": authorized})


@pytest.mark.parametrize("timeout", [0, -1, 301, True, "10"])
def test_invalid_timeout(controlled, timeout):
    target, options = controlled
    with pytest.raises(RunnerInputError, match="timeout"):
        run_scanners(target, **options, timeout_seconds=timeout)


def test_missing_and_empty_directory_never_clean(controlled, tmp_path):
    target, options = controlled
    with pytest.raises(RunnerInputError, match="missing"):
        run_scanners(target / "nonexistent", **options)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RunnerInputError, match="Scope must contain"):
        run_scanners(empty, **options)


@pytest.mark.parametrize("relative", ["app.py", "requirements.txt", ".github/workflows/sample.yml"])
def test_scope_requires_each_category(controlled, relative):
    target, options = controlled
    (target / relative).unlink()
    with pytest.raises(RunnerInputError, match="Scope must contain"):
        run_scanners(target, **options)


@pytest.mark.parametrize(
    "name", [".semgrepignore", ".gitleaksignore", "osv-scanner.toml", "yarn.lock", "setup.py"]
)
def test_target_supplied_scanner_or_unsupported_dependency_configuration_rejected(controlled, name):
    target, options = controlled
    (target / name).write_text("synthetic fixture only\n")
    with pytest.raises(RunnerInputError, match="Unsupported workspace"):
        run_scanners(target, **options)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory-symlink"])
def test_link_or_special_scope_rejected(controlled, tmp_path, kind):
    target, options = controlled
    outside = tmp_path / "sensitive.txt"
    outside.write_text("SYNTHETIC_NOT_A_SECRET")
    named = target / "other.txt"
    if kind == "symlink":
        named.symlink_to(outside)
    elif kind == "hardlink":
        os.link(outside, named)
    elif kind == "fifo":
        os.mkfifo(named)
    else:
        named.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(RunnerInputError, match="symlink|hard-linked"):
        run_scanners(target, **options)


def test_symlink_root_rejected(controlled, tmp_path):
    target, options = controlled
    alias = tmp_path / "symlink"
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(RunnerInputError, match="Symlink"):
        run_scanners(alias, **options)


def test_target_rules_cannot_control_runner(controlled):
    target, options = controlled
    rules = target / "rules.yml"
    rules.write_text(RULES)
    with pytest.raises(RunnerInputError, match="outside"):
        run_scanners(target, **{**options, "semgrep_rules": rules})


@pytest.mark.parametrize(
    "data",
    [
        "rules: []",
        "rules: *unknown",
        "rules: []\nrules: []",
        "include: https://example.invalid/",
        RULES + "    paths: {exclude: ['app.py']}\n",
    ],
)
def test_nonlocal_or_ambiguous_semgrep_rule_rejected(controlled, data):
    target, options = controlled
    options["semgrep_rules"].write_text(data)
    with pytest.raises(RunnerInputError, match="Semgrep rules"):
        run_scanners(target, **options)


def test_gitleaks_extend_path_rejected(controlled):
    target, options = controlled
    options["gitleaks_config"].write_text('[extend]\npath = "/outside/rules.toml"\n')
    with pytest.raises(RunnerInputError, match="external file"):
        run_scanners(target, **options)


@pytest.mark.parametrize(
    "data", ["-r extra.txt\n", "requests>=2.19.0\n", "requests @ https://example.invalid\n", ""]
)
def test_unpinned_or_remote_dependency_rejected(controlled, data):
    target, options = controlled
    (target / "requirements.txt").write_text(data)
    with pytest.raises(RunnerInputError, match="dependency lockfile"):
        run_scanners(target, **options)


def test_unpaired_npm_manifest_rejected(controlled):
    target, options = controlled
    (target / "package.json").write_text('{"dependencies":{"lodash":"4.17.20"}}')
    with pytest.raises(RunnerInputError, match="paired npm manifest"):
        run_scanners(target, **options)


@pytest.mark.parametrize("kind", ["binary", "unsupported", "large"])
def test_nontext_unsupported_and_oversized_source_rejected(controlled, kind):
    target, options = controlled
    if kind == "binary":
        (target / "binary.txt").write_bytes(b"\0")
    elif kind == "unsupported":
        (target / "unknown.go").write_text("package synthetic")
    else:
        (target / "oversize.txt").write_bytes(b"x" * (runner.MAX_FILE_BYTES + 1))
    with pytest.raises(RunnerInputError, match="Non-text|Unsupported|bounds"):
        run_scanners(target, **options)


def _fake_scans(monkeypatch, *, uncovered=None, missing=None, out_of_scope=False):
    fixtures = {
        Scanner.SEMGREP: FIXTURES / "semgrep/native-clean.json",
        Scanner.OSV: FIXTURES / "osv/clean.json",
        Scanner.GITLEAKS: FIXTURES / "gitleaks/clean.json",
        Scanner.ZIZMOR: FIXTURES / "zizmor/clean.json",
    }

    def verify(scanner, executable, *args, **kwargs):
        if scanner == missing:
            raise runner._ExecutionError("MISSING_EXECUTABLE")
        return executable

    def scan(scanner, executable, **kwargs):
        if out_of_scope and scanner == Scanner.SEMGREP:
            # The saved positive fixture points at a file absent from this target.
            return 0, FIXTURES / "semgrep/native-positive.json", True
        return 0, fixtures[scanner], scanner != uncovered

    monkeypatch.setattr(runner, "_verify", verify)
    monkeypatch.setattr(runner, "_scan", scan)


def test_clean_adapter_integration_and_provenance(controlled, monkeypatch):
    target, options = controlled
    _fake_scans(monkeypatch)
    result = run_scanners(target, **options)
    assert result.report.status is ScanStatus.SUCCESS
    assert _gate(result.report).decision is Decision.PASS
    assert result.report.is_clean
    trace = result.to_dict()
    assert trace["file_count"] == 3
    assert trace["osv_network"] is False
    assert all(row["status"] == "SUCCESS" for row in trace["scanners"])
    encoded = json.dumps(trace)
    assert str(target) not in encoded
    assert "requests" not in encoded
    assert run_scanners(target, **options).to_dict() == trace
    (target / "app.py").write_text("value = 2\n")
    assert run_scanners(target, **options).snapshot_sha256 != result.snapshot_sha256


@pytest.mark.parametrize("scanner", list(Scanner))
def test_false_clean_coverage_mismatch_fails_closed(controlled, monkeypatch, scanner):
    target, options = controlled
    _fake_scans(monkeypatch, uncovered=scanner)
    result = run_scanners(target, **options)
    assert result.report.status is ScanStatus.PARTIAL
    assert _gate(result.report).decision is Decision.BLOCK
    entry = next(row for row in result.records if row.scanner == scanner)
    assert entry.status == "FAILED" and entry.reason == "COVERAGE_UNVERIFIED"
    assert entry.exit_code == 0  # Preserve the actual scanner exit; do not invent a failure code.


@pytest.mark.parametrize("scanner", list(Scanner))
def test_missing_executable_is_not_clean(controlled, monkeypatch, scanner):
    target, options = controlled
    _fake_scans(monkeypatch, missing=scanner)
    result = run_scanners(target, **options)
    assert _gate(result.report).decision is Decision.BLOCK
    entry = next(row for row in result.records if row.scanner == scanner)
    assert entry.reason == "MISSING_EXECUTABLE" and not entry.version_verified


def test_out_of_scope_normalised_report_is_rejected(controlled, monkeypatch):
    target, options = controlled
    _fake_scans(monkeypatch, out_of_scope=True)
    result = run_scanners(target, **options)
    assert result.report.status is ScanStatus.PARTIAL
    assert not result.report.findings
    assert result.records[0].reason == "OUT_OF_SCOPE_REPORT"


def test_scope_hash_proof_excludes_git_only(controlled, monkeypatch):
    target, options = controlled
    git = target / ".git"
    git.mkdir()
    (git / "unreadable").write_bytes(b"\0")
    _fake_scans(monkeypatch)
    result = run_scanners(target, **options)
    assert result.git_metadata_excluded and result.file_count == 3


def test_coverage_parses_all_native_scanner_evidence(controlled, tmp_path):
    target, _ = controlled
    snapshot = runner._snapshot(target, tmp_path / "snapshot")
    root = tmp_path / "snapshot"
    semgrep = json.dumps({"errors": [], "paths": {"scanned": ["app.py"]}, "skipped_rules": []}).encode()
    assert runner._covered(Scanner.SEMGREP, semgrep, b"", snapshot, root)
    assert not runner._covered(Scanner.SEMGREP, semgrep, b"Warning: skipped", snapshot, root)
    assert not runner._covered(
        Scanner.SEMGREP, b'{"errors":[],"paths":{"scanned":[]}}', b"", snapshot, root
    )
    logs = f"INF scanned ~{snapshot.size} bytes ({snapshot.size} bytes) in 1ms\n".encode()
    assert runner._covered(Scanner.GITLEAKS, b"[]", logs, snapshot, root)
    assert not runner._covered(Scanner.GITLEAKS, b"[]", b"", snapshot, root)
    assert not runner._covered(
        Scanner.GITLEAKS, b'[{"Secret":"not-redacted","Match":"x"}]', logs, snapshot, root
    )
    assert runner._covered(
        Scanner.ZIZMOR,
        b"[]",
        b"INFO audit: completed .github/workflows/sample.yml\n",
        snapshot,
        root,
    )
    assert not runner._covered(Scanner.ZIZMOR, b"[]", b"", snapshot, root)
    osv = json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(root / "requirements.txt")},
                    "packages": [
                        {"package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"}}
                    ],
                }
            ]
        }
    ).encode()
    assert runner._covered(Scanner.OSV, osv, b"", snapshot, root)
    assert not runner._covered(Scanner.OSV, osv, b"Error: no offline database", snapshot, root)
    assert not runner._covered(Scanner.OSV, b'{"results":[]}', b"", snapshot, root)


def test_bounded_subprocess_timeout_and_output(controlled, tmp_path, monkeypatch):
    target, _ = controlled
    work = tmp_path / "work"
    work.mkdir()
    env = {"PATH": os.defpath}
    with pytest.raises(runner._ExecutionError, match="TIMEOUT"):
        runner._execute(
            [sys.executable, "-I", "-c", "import time;time.sleep(10)"],
            cwd=target,
            env=env,
            timeout=1,
            work=work,
        )
    monkeypatch.setattr(runner, "MAX_REPORT_BYTES", 1024)
    with pytest.raises(runner._ExecutionError, match="OUTPUT_LIMIT"):
        runner._execute(
            [sys.executable, "-I", "-c", "print('x'*5000)"],
            cwd=target,
            env=env,
            timeout=3,
            work=work,
        )


def test_isolated_environment_does_not_inherit_keys(controlled, tmp_path, monkeypatch):
    target, _ = controlled
    monkeypatch.setenv("OPENSECGATE_SYNTHETIC_TOKEN", "this-is-not-a-real-secret")
    state = tmp_path / "state"
    state.mkdir()
    env = runner._isolated_environment(state)
    assert "OPENSECGATE_SYNTHETIC_TOKEN" not in env
    code, out, err = runner._execute(
        [
            sys.executable,
            "-I",
            "-c",
            "import os; print(os.getenv('OPENSECGATE_SYNTHETIC_TOKEN','not-inherited'))",
        ],
        cwd=target,
        env=env,
        timeout=3,
        work=state,
    )
    assert code == 0 and out.strip() == b"not-inherited" and not err


def test_native_binary_hash_mismatch_rejected_before_execution(tmp_path, monkeypatch):
    path = tmp_path / "gitleaks"
    path.write_bytes(b"synthetic non-executable text")
    path.chmod(0o700)
    assert hashlib.sha256(path.read_bytes()).hexdigest() != "0" * 64

    def must_not_execute(*args, **kwargs):
        pytest.fail("Unexpected scanner execution")

    monkeypatch.setattr(runner, "_execute", must_not_execute)
    with pytest.raises(runner._ExecutionError, match="DIGEST_MISMATCH"):
        runner._verify(
            Scanner.GITLEAKS,
            path,
            {"version": "8.30.1", "executable_sha256": "0" * 64},
            env={},
            work=tmp_path,
            timeout=1,
        )


def test_path_traversal_lexical_alias_is_not_accepted(controlled):
    target, options = controlled
    with pytest.raises(RunnerInputError, match="Traversal"):
        run_scanners(target / ".." / "source", **options)


def test_directory_limit_including_empty_dirs(controlled, monkeypatch):
    target, options = controlled
    monkeypatch.setattr(runner, "MAX_DIRS", 2)
    with pytest.raises(RunnerInputError, match="directory bounds"):
        run_scanners(target, **options)


@pytest.mark.parametrize(
    "data",
    [
        '[Extend]\nPath = "/outside"\n[[rules]]\nid="synthetic"\nregex="marker"\n',
        '[extend]\nuseDefault = true\nPath = "/outside"\n',
    ],
)
def test_gitleaks_extension_casing_cannot_bypass_validator(controlled, data):
    target, options = controlled
    options["gitleaks_config"].write_text(data)
    with pytest.raises(RunnerInputError, match="external file"):
        run_scanners(target, **options)


@pytest.mark.parametrize(
    "extra",
    [
        "    validators: []\n",
        "    options: {}\n",
        "    include: remote\n",
        "    metadata: {}\n    mode: join\n",
    ],
)
def test_semgrep_advanced_or_network_enabled_rule_features_rejected(controlled, extra):
    target, options = controlled
    options["semgrep_rules"].write_text(RULES + extra)
    with pytest.raises(RunnerInputError, match="Semgrep rules"):
        run_scanners(target, **options)


@pytest.mark.parametrize(
    "package_lock",
    [
        {"lockfileVersion": 3, "packages": {"node_modules/x": {"version": "1.0.0"}}},
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"missing": "^1.0.0"}},
                "node_modules/x": {"version": "1.0.0"},
            },
        },
        {
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/x": {"version": "1.0.0", "dependencies": {"missing": "^1.0.0"}},
            },
        },
        {
            "lockfileVersion": 3,
            "packages": {"": {}, "node_modules/x/../../y": {"version": "1.0.0"}},
        },
        {
            "lockfileVersion": 3,
            "packages": {"": {}, "node_modules/x": {"link": "false", "version": "1.0.0"}},
        },
    ],
)
def test_incomplete_or_malformed_npm_lock_scope(controlled, package_lock):
    target, options = controlled
    (target / "package-lock.json").write_text(json.dumps(package_lock))
    with pytest.raises(RunnerInputError, match="dependency lockfile"):
        run_scanners(target, **options)


def test_supported_npm_nested_and_hoisted_scope(controlled, tmp_path):
    target, _ = controlled
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"outer": "^1.0.0"}},
            "node_modules/outer": {
                "version": "1.0.0",
                "dependencies": {"inner": "^2", "hoisted": "^3"},
            },
            "node_modules/outer/node_modules/inner": {"version": "2.0.0"},
            "node_modules/hoisted": {"version": "3.0.0"},
        },
    }
    (target / "package-lock.json").write_text(json.dumps(lock))
    snapshot = runner._snapshot(target, tmp_path / "snapshot")
    assert snapshot.packages["package-lock.json"] == {
        ("npm", "outer", "1.0.0"),
        ("npm", "inner", "2.0.0"),
        ("npm", "hoisted", "3.0.0"),
    }


def test_conflicting_pypi_duplicates_rejected(controlled):
    target, options = controlled
    (target / "requirements.txt").write_text("requests==2.19.0\nRequests==2.20.0\n")
    with pytest.raises(RunnerInputError, match="dependency lockfile"):
        run_scanners(target, **options)


def test_snapshot_changes_are_rejected_without_touching_original(controlled, monkeypatch):
    target, options = controlled
    _fake_scans(monkeypatch)
    previous = runner._scan

    def mutate(scanner, executable, **kwargs):
        if scanner == Scanner.SEMGREP:
            (kwargs["root"] / "app.py").write_text("altered snapshot only\n")
        return previous(scanner, executable, **kwargs)

    monkeypatch.setattr(runner, "_scan", mutate)
    with pytest.raises(RunnerInputError, match="altered"):
        run_scanners(target, **options)
    assert (target / "app.py").read_text() == "value = 1\n"


def test_semgrep_install_provenance_and_record_integrity(tmp_path):
    import base64

    from opensecgate.runner import _verify_semgrep_install

    venv = tmp_path / ".scanner-tools/semgrep-venv"
    launcher = venv / "bin/semgrep"
    site = venv / "lib/python3.11/site-packages"
    record = site / "semgrep-1.190.0.dist-info/RECORD"
    core = site / "semgrep/bin/semgrep-core"
    installation = tmp_path / "reports/scanners/installation.json"
    for path in (launcher, core, record, installation):
        path.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_bytes(b"synthetic launcher")
    core.write_bytes(b"synthetic core")

    def make_row(name, path):
        data = path.read_bytes()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        return f"{name},sha256={digest},{len(data)}"

    record.write_text(
        make_row("../../../bin/semgrep", launcher)
        + "\n"
        + make_row("semgrep/bin/semgrep-core", core)
        + "\n"
    )
    digest = "a" * 64
    installation.write_text(json.dumps({"semgrep": {"version": "1.190.0", "sha256": digest}}))
    pin = {"version": "1.190.0", "wheel_sha256": digest}
    _verify_semgrep_install(launcher, pin)
    with pytest.raises(runner._ExecutionError, match="PIN_MISMATCH"):
        _verify_semgrep_install(launcher, {**pin, "wheel_sha256": "b" * 64})
    core.write_bytes(b"tampered core")
    with pytest.raises(runner._ExecutionError, match="INTEGRITY_UNVERIFIED"):
        _verify_semgrep_install(launcher, pin)


@pytest.mark.parametrize("online", [False, True])
def test_online_proxy_transport_is_osv_only_and_does_not_inherit_keys(
    controlled, tmp_path, monkeypatch, online
):
    target, options = controlled
    _fake_scans(monkeypatch)
    proxy = "http://approved-proxy.example.invalid:8080"
    ca = tmp_path / "trusted-ca.pem"
    ca.write_text("synthetic local CA path")
    monkeypatch.setenv("HTTP_PROXY", proxy)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-never-inherit")
    monkeypatch.setenv("OSV_API_KEY", "synthetic-never-inherit")
    observed = {}
    fake_scan = runner._scan

    def scan(scanner, executable, **kwargs):
        observed[scanner] = dict(kwargs["env"])
        return fake_scan(scanner, executable, **kwargs)

    monkeypatch.setattr(runner, "_scan", scan)
    result = run_scanners(target, **options, allow_osv_network=online)
    assert result.report.status is ScanStatus.SUCCESS
    for scanner, env in observed.items():
        assert "GITHUB_TOKEN" not in env and "OSV_API_KEY" not in env
        if scanner == Scanner.OSV and online:
            assert env["HTTP_PROXY"] == env["HTTPS_PROXY"] == proxy
            assert env["SSL_CERT_FILE"] == str(ca)
            assert env["NO_PROXY"] == "localhost,127.0.0.1"
        else:
            assert not {"HTTP_PROXY", "HTTPS_PROXY", "SSL_CERT_FILE", "NO_PROXY"} & set(env)
    assert proxy not in json.dumps(result.to_dict())


@pytest.mark.parametrize(
    "proxy",
    [
        "http://name:password@proxy.example.invalid:8080",
        "http://proxy.example.invalid/?credential=x",
        "http://proxy.example.invalid/#secret",
        "file:///private",
        "http://proxy.example.invalid:99999",
        "http://proxy.example.invalid:8080\nextra",
    ],
)
def test_unsupported_proxy_cannot_be_passed_to_osv(controlled, monkeypatch, proxy):
    target, options = controlled
    _fake_scans(monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    result = run_scanners(target, **options, allow_osv_network=True)
    row = next(x for x in result.records if x.scanner == Scanner.OSV)
    assert row.status == "FAILED"
    assert row.reason == "NETWORK_CONFIGURATION_INVALID"
    assert result.report.status == ScanStatus.PARTIAL
    assert _gate(result.report).decision == Decision.BLOCK
    assert proxy not in json.dumps(result.to_dict())


def test_native_report_line_outside_snapshot_blocks(controlled, monkeypatch, tmp_path):
    target, options = controlled
    _fake_scans(monkeypatch)
    fake_scan = runner._scan
    fixture = json.loads((FIXTURES / "semgrep/native-positive.json").read_text(encoding="utf-8"))
    fixture["paths"]["scanned"] = ["app.py"]
    fixture["results"][0]["path"] = "app.py"
    fixture["results"][0]["start"]["line"] = 99
    fixture["results"][0]["end"]["line"] = 99
    bad_report = tmp_path / "bad-location.json"
    bad_report.write_text(json.dumps(fixture), encoding="utf-8")

    def scan(scanner, executable, **kwargs):
        if scanner == Scanner.SEMGREP:
            return 0, bad_report, True
        return fake_scan(scanner, executable, **kwargs)

    monkeypatch.setattr(runner, "_scan", scan)
    result = run_scanners(target, **options)
    assert result.records[0].reason == "INVALID_LOCATION_REPORT"
    assert result.report.status is ScanStatus.PARTIAL
    assert not result.report.findings
    assert _gate(result.report).decision is Decision.BLOCK


def test_native_context_from_actual_same_snapshot(controlled, monkeypatch, tmp_path):
    from opensecgate.context import EvidenceState
    from opensecgate.issue_evidence import AnchorState

    target, options = controlled
    workflow = target / ".github/workflows/sample.yml"
    workflow.write_text(
        "name: Synthetic\non: pull_request_target\npermissions: write-all\njobs:\n"
        "  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
    )
    _fake_scans(monkeypatch)
    fake_scan = runner._scan
    rows = json.loads((FIXTURES / "zizmor/positive.json").read_text(encoding="utf-8"))
    for row in rows:
        for loc in row["locations"]:
            loc["symbolic"]["key"]["Local"]["verbatim_path"] = ".github/workflows/sample.yml"
    report = tmp_path / "actual-workflow.json"
    report.write_text(json.dumps(rows), encoding="utf-8")

    def scan(scanner, executable, **kwargs):
        if scanner == Scanner.ZIZMOR:
            return 14, report, True
        return fake_scan(scanner, executable, **kwargs)

    # A separately supplied contradictory file cannot overwrite actual snapshot context.
    substitute = tmp_path / "substitute.yml"
    substitute.write_text(WORKFLOW)
    inputs = ContextInputs(as_of=date(2026, 12, 29),
                           workflow_files={".github/workflows/sample.yml": substitute})
    monkeypatch.setattr(runner, "_scan", scan)
    result = run_scanners(target, **options, context_inputs=inputs)
    assert result.enriched is not None
    for context in result.enriched.contexts:
        privilege = context.workflow_privilege
        assert privilege.write_permissions.state == EvidenceState.KNOWN
        assert privilege.write_permissions.value is True
        assert privilege.risky_triggers.value == ("pull_request_target",)
        assert privilege.unpinned_actions.value is True
    assert any(anchor.state == AnchorState.MUTABLE_REF for anchor in result.anchors)
    decision = evaluate_report(result.enriched, load_policy(ROOT / "policy.yml"))
    baseline = _gate(result.report)
    assert max(row.score for row in decision.findings) > max(row.score for row in baseline.findings)
    assert decision.decision == Decision.BLOCK


def test_exact_pypi_pin_anchor_and_unknown_version(controlled, tmp_path):
    from opensecgate.issue_evidence import AnchorState
    from opensecgate.models import Category, Finding, Severity

    target, _ = controlled
    (target / "requirements.txt").write_text("# comment\nRequests==2.19.0\n")
    root = tmp_path / "snapshot"
    snapshot = runner._snapshot(target, root)
    finding = Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY,
                      severity=Severity.HIGH, rule_id="CVE-2020-0000", message="Scanner match",
                      file_path="requirements.txt", package_ecosystem="PyPI",
                      package_name="requests", package_version="2.19.0")
    anchor = runner._native_anchor(finding, root, snapshot, {})
    assert anchor.state == AnchorState.PIN and anchor.line_number == 2
    from dataclasses import replace

    wrong = replace(finding, package_version="2.19.1")
    result = runner._native_anchor(wrong, root, snapshot, {})
    assert result.state == AnchorState.FILE and result.line_number is None


@pytest.mark.parametrize(("size", "log", "expected"), [
    (3149, "INF scanned ~3149 bytes (3.15 KB) in 3.97ms", True),
    (1000000, "INF scanned ~1000000 bytes (1 MB) in 3ms", True),
    (3149, "INF scanned ~3148 bytes (3.15 KB) in 3ms", False),
    (3149, "INF scanned ~3148 bytes (3149 bytes) in 3ms", False),
    (3149, "INF scanned ~3149 bytes (3148 bytes) in 3ms", False),
    (3149, "INF scanned ~3149 bytes (3.15 KB)\nINF scanned ~1 bytes (1 bytes)", False),
    (3149, "INF scanned ~3.15 KB", False),
])
def test_gitleaks_rounded_human_size_never_replaces_exact_count(size, log, expected, tmp_path):
    assert runner._covered(
        Scanner.GITLEAKS, b"[]", log.encode(), SimpleNamespace(size=size), tmp_path
    ) is expected
