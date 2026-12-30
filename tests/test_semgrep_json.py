"""Strict tests of the native Semgrep CE JSON contract and legacy parity."""
import hashlib
import json
from pathlib import Path

import pytest

from opensecgate.adapters.semgrep import read_semgrep_json, semgrep_reports_match
from opensecgate.cli_inputs import InputError, load_bundle
from opensecgate.integration import ReportInput, combine_reports
from opensecgate.models import Diagnostic, Scanner, ScanStatus, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "semgrep"
VERSION = "1.190.0"


@pytest.fixture
def native():
    return json.loads((FIXTURES / "native-positive.json").read_text(encoding="utf-8"))


@pytest.fixture
def sarif():
    result = json.loads((FIXTURES / "positive.sarif").read_text(encoding="utf-8"))
    result["runs"][0]["tool"]["driver"]["semanticVersion"] = VERSION
    return result


def write(tmp_path, data, name="native.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read(tmp_path, data, code=0, version=VERSION):
    return read_semgrep_json(write(tmp_path, data), exit_code=code, expected_version=version)


def test_native_findings_safe_and_exact(native, tmp_path):
    native["results"][0]["extra"].update({
        "lines": "DO_NOT_EXPORT", "fingerprint": "DO_NOT_EXPORT",
        "metadata": {"arbitrary": "DO_NOT_EXPORT"}, "message": "DO_NOT_EXPORT",
        "fix": "DO_NOT_EXPORT",
    })
    result = read(tmp_path, native)
    assert result.status == ScanStatus.SUCCESS
    f = result.findings[0]
    assert (f.rule_id, f.file_path, f.line_number, f.column_number, f.severity) == (
        "opensecgate-synthetic-print", "example.py", 1, 1, Severity.MEDIUM
    )
    assert dict(f.metadata) == {"end_line": 1, "end_column": 26}
    assert "DO_NOT_EXPORT" not in json.dumps(result.to_dict())


@pytest.mark.parametrize(("level", "severity"), [
    ("ERROR", Severity.HIGH), ("WARNING", Severity.MEDIUM), ("INFO", Severity.LOW)
])
def test_severity(native, tmp_path, level, severity):
    native["results"][0]["extra"]["severity"] = level
    assert read(tmp_path, native).findings[0].severity == severity


@pytest.mark.parametrize("key", ["version", "results", "paths", "errors", "skipped_rules"])
def test_missing_required_fields(native, tmp_path, key):
    del native[key]
    assert read(tmp_path, native).status == ScanStatus.FAILED


@pytest.mark.parametrize("code", [1, 2, 99, -1])
def test_actual_process_exit(native, tmp_path, code):
    result = read(tmp_path, native, code=code)
    assert result.status == ScanStatus.PARTIAL
    assert result.diagnostic == Diagnostic.EXECUTION_FAILED
    assert len(result.findings) == 1


@pytest.mark.parametrize("code", [False, True, "0", None])
def test_noninteger_exit(native, tmp_path, code):
    assert read(tmp_path, native, code=code).status == ScanStatus.FAILED


def test_version_mismatch(native, tmp_path):
    assert read(tmp_path, native, version="1.189.0").diagnostic == Diagnostic.UNSUPPORTED_FORMAT


@pytest.mark.parametrize("mutate", [
    lambda x: x.update(errors=[{"private": "DO_NOT_EXPORT"}]),
    lambda x: x.update(skipped_rules=["synthetic"]),
    lambda x: x["paths"].update(skipped=[{"path": "other.py"}]),
    lambda x: x["paths"]["scanned"].append("example.py"),
])
def test_preserve_positive_but_never_success_on_incomplete(native, tmp_path, mutate):
    mutate(native)
    result = read(tmp_path, native)
    assert result.status == ScanStatus.PARTIAL and result.diagnostic == Diagnostic.INCOMPLETE_REPORT
    assert len(result.findings) == 1
    assert "DO_NOT_EXPORT" not in json.dumps(result.to_dict())


@pytest.mark.parametrize("mutate", [
    lambda x: x["results"][0].update(check_id="bad/id"),
    lambda x: x["results"][0].update(path="../outside.py"),
    lambda x: x["results"][0].update(path="other.py"),
    lambda x: x["results"][0].update(path="example%2epy"),
    lambda x: x["results"][0]["start"].update(line=True),
    lambda x: x["results"][0]["start"].update(col=0),
    lambda x: x["results"][0]["start"].update(offset=-1),
    lambda x: x["results"][0]["end"].update(offset=-1),
    lambda x: x["results"][0]["extra"].update(severity="UNSUPPORTED"),
    lambda x: x["results"][0]["extra"].update(severity=[]),
    lambda x: x["results"][0]["extra"].update(message=""),
])
def test_invalid_finding_never_clean(native, tmp_path, mutate):
    mutate(native)
    result = read(tmp_path, native)
    assert result.status == ScanStatus.FAILED
    assert not result.findings


def test_empty_is_only_clean_with_scanned_paths(tmp_path):
    clean = json.loads((FIXTURES / "native-clean.json").read_text(encoding="utf-8"))
    assert read(tmp_path, clean).status == ScanStatus.SUCCESS
    clean["paths"]["scanned"] = []
    assert read(tmp_path, clean).status == ScanStatus.FAILED


@pytest.mark.parametrize("contents", ['{"results":[],"results":[]}', '{"a":NaN}', "{", "[]"])
def test_malformed_json(tmp_path, contents):
    p = tmp_path / "bad.json"
    p.write_text(contents, encoding="utf-8")
    assert read_semgrep_json(p, exit_code=0).status == ScanStatus.FAILED


def test_parity_same_identity_not_only_count(native, sarif, tmp_path):
    a = write(tmp_path, native)
    b = write(tmp_path, sarif, "legacy.sarif")
    assert semgrep_reports_match(a, b, exit_code=0)
    for key, value in (("check_id", "different"), ("path", "other.py")):
        good = native["results"][0][key]
        native["results"][0][key] = value
        if key == "path":
            native["paths"]["scanned"].append(value)
        assert not semgrep_reports_match(write(tmp_path, native), b, exit_code=0)
        native["results"][0][key] = good
    native["results"][0]["extra"]["severity"] = "ERROR"
    assert not semgrep_reports_match(write(tmp_path, native), b, exit_code=0)


def test_parity_checks_end_and_duplicate_count(native, sarif, tmp_path):
    b = write(tmp_path, sarif, "legacy.sarif")
    original = native["results"][0]["end"]["col"]
    native["results"][0]["end"]["col"] = 25
    assert not semgrep_reports_match(write(tmp_path, native), b, exit_code=0)
    native["results"][0]["end"]["col"] = original
    native["results"].append(native["results"][0])
    assert not semgrep_reports_match(write(tmp_path, native), b, exit_code=0)
    sarif["runs"][0]["results"].append(sarif["runs"][0]["results"][0])
    assert semgrep_reports_match(write(tmp_path, native), write(tmp_path, sarif, "legacy.sarif"),
                                 exit_code=0)
    assert len(read(tmp_path, native).findings) == 2


def test_parity_rejects_sarif_errors_and_version(native, sarif, tmp_path):
    a = write(tmp_path, native)
    b = write(tmp_path, sarif, "legacy.sarif")
    assert not semgrep_reports_match(a, b, exit_code=1)
    sarif["runs"][0]["tool"]["driver"]["semanticVersion"] = "1.0.0"
    assert not semgrep_reports_match(a, write(tmp_path, sarif, "legacy.sarif"), exit_code=0)


def test_explicit_native_replay_and_legacy_defaults(native, sarif, tmp_path):
    a = write(tmp_path, native)
    b = write(tmp_path, sarif, "legacy.sarif")
    j = combine_reports([ReportInput(scanner=Scanner.SEMGREP, path=a, version=VERSION,
                                     exit_code=0, report_format="json")])
    s = combine_reports([ReportInput(scanner=Scanner.SEMGREP, path=b, version=VERSION,
                                     exit_code=0)])
    assert j.findings == s.findings
    assert j.scans[0].status == s.scans[0].status == ScanStatus.SUCCESS
    assert combine_reports([ReportInput(scanner=Scanner.SEMGREP, path=a, version=VERSION,
                                       exit_code=0)]).scans[0].status == ScanStatus.FAILED


def test_bundle_explicit_format_hash_verified(native, tmp_path):
    a = write(tmp_path, native)
    bundle = {"schema_version": 1, "as_of": "2026-12-29", "reports": [{
        "scanner": "semgrep", "version": VERSION, "path": a.name, "exit_code": 0,
        "format": "json", "sha256": hashlib.sha256(a.read_bytes()).hexdigest(),
    }]}
    p = write(tmp_path, bundle, "bundle.json")
    staged = tmp_path / "staged"
    staged.mkdir()
    _, rows, provenance = load_bundle(p, staged)
    assert rows[0].report_format == "json" and provenance["reports"][0]["format"] == "json"
    assert combine_reports(rows).scans[0].status == ScanStatus.SUCCESS
    bundle["reports"][0]["format"] = "xml"
    with pytest.raises(InputError):
        load_bundle(write(tmp_path, bundle, "bad-bundle.json"), tmp_path / "staged")



@pytest.mark.parametrize("mismatch", [False, True])
def test_native_runner_uses_json_not_sarif(native, sarif, tmp_path, monkeypatch, mismatch):
    from types import SimpleNamespace

    from opensecgate import runner

    root = tmp_path / "scope"
    root.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    if mismatch:
        sarif["runs"][0]["results"][0]["ruleId"] = "different-rule"
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"] = "different-rule"

    def execute(command, **_kwargs):
        assert "--json" in command
        corroboration = Path(command[command.index("--sarif-output") + 1])
        corroboration.write_text(json.dumps(sarif), encoding="utf-8")
        return 0, json.dumps(native).encode(), b""

    monkeypatch.setattr(runner, "_execute", execute)
    code, report, covered = runner._scan(
        Scanner.SEMGREP, "/synthetic/semgrep", root=root, work=work,
        env={}, snapshot=SimpleNamespace(code=["example.py"]), timeout=10,
        allow_network=False, rules=tmp_path / "rules.yml", config=tmp_path / "unused.toml"
    )
    assert report.name == "report.json" and json.loads(report.read_text()) == native
    assert covered is not mismatch
    assert code == 0


def test_legacy_corroboration_absent_is_unverified(native, tmp_path):
    a = write(tmp_path, native)
    assert not semgrep_reports_match(a, tmp_path / "absent.sarif", exit_code=0)


def test_parity_traversal_and_reversed_endpoint_are_rejected(native, sarif, tmp_path):
    native["results"][0]["end"]["col"] = 0
    assert not semgrep_reports_match(write(tmp_path, native),
                                     write(tmp_path, sarif, "legacy.sarif"), exit_code=0)



def test_native_corroboration_symlink_is_unverified(native, sarif, tmp_path):
    a = write(tmp_path, native)
    b = write(tmp_path, sarif, "legacy.sarif")
    alias = tmp_path / "alias.sarif"
    try:
        alias.symlink_to(b)
    except OSError:
        pytest.skip("Symbolic links unavailable on this host")
    assert not semgrep_reports_match(a, alias, exit_code=0)

