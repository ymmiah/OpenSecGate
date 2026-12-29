"""Negative context evidence must not create a known scope discount or import claim."""

import json
import subprocess
from datetime import date
from pathlib import Path

import pytest

from opensecgate.context import EvidenceState
from opensecgate.decision import Decision, evaluate_report
from opensecgate.dependency_context import (
    DependencyRole,
    DependencyScope,
    PipScopeReports,
    RoleReason,
    ScopeReason,
    classify_dependencies,
    classify_dependency_scopes,
)
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.import_context import ImportStatus, classify_imports
from opensecgate.integration import CombinedReport, ScanSummary
from opensecgate.models import Category, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]
NPM = "package-lock.json"
PYPI = "requirements.txt"
FIXTURES = ROOT / "tests/fixtures/dependency_scope"


def _finding(ecosystem, name, source, version="1.0.0"):
    return Finding(
        scanner=Scanner.OSV,
        rule_id="SYNTHETIC-AUDIT",
        category=Category.DEPENDENCY,
        severity=Severity.HIGH,
        message="Synthetic context audit evidence.",
        file_path=source,
        package_ecosystem=ecosystem,
        package_name=name,
        package_version=version,
    )


def _write_npm(path, packages, lock_version=3):
    path.write_text(
        json.dumps({"lockfileVersion": lock_version, "packages": packages}), encoding="utf-8"
    )
    return path


def _assert_no_discount(finding, inputs):
    scans = tuple(
        ScanSummary(
            scanner,
            "1.0.0",
            1 if scanner == Scanner.OSV else 0,
            ScanStatus.SUCCESS,
            None,
            (0,) if scanner == Scanner.OSV else (),
        )
        for scanner in Scanner
    )
    enriched = enrich_report(CombinedReport(scans, (finding,), ()), inputs=inputs)
    assert enriched.contexts[0].dependency_scope.state == EvidenceState.UNKNOWN
    result = evaluate_report(enriched, load_policy(ROOT / "policy.yml"))
    assert result.input_valid
    assert result.decision == Decision.BLOCK
    assert (
        next(
            item.points
            for item in result.findings[0].contributions
            if item.signal == "dependency_scope"
        )
        == 0
    )


@pytest.mark.parametrize("lock_version", [2, 3])
@pytest.mark.parametrize("field", ["dependencies", "optionalDependencies", "peerDependencies"])
def test_root_runtime_declaration_contradicts_dev_only_flag(tmp_path, field, lock_version):
    path = _write_npm(
        tmp_path / "lock.json",
        {
            "": {field: {"runtime": "1.0.0"}},
            "node_modules/runtime": {"version": "1.0.0", "dev": True},
        },
        lock_version,
    )
    finding = _finding("npm", "runtime", NPM)
    (result,) = classify_dependency_scopes([finding], npm_lockfiles={NPM: path})
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)
    _assert_no_discount(finding, ContextInputs(as_of=date(2026, 12, 28), npm_lockfiles={NPM: path}))


@pytest.mark.parametrize(
    "declaring_location,installed_slot",
    [
        ("node_modules/runtime", "node_modules/helper"),
        ("node_modules/runtime", "node_modules/runtime/node_modules/helper"),
        (
            "node_modules/runtime/node_modules/nested",
            "node_modules/runtime/node_modules/helper",
        ),
    ],
)
def test_runtime_package_declared_dependency_nearest_slot_contradiction(
    tmp_path, declaring_location, installed_slot
):
    path = _write_npm(
        tmp_path / "lock.json",
        {
            "": {"dependencies": {"runtime": "1.0.0"}},
            "node_modules/runtime": {"version": "1.0.0"},
            declaring_location: {"version": "1.0.0", "dependencies": {"helper": "1.0.0"}},
            installed_slot: {"version": "1.0.0", "dev": True},
        },
    )
    finding = _finding("npm", "helper", NPM)
    (result,) = classify_dependency_scopes([finding], npm_lockfiles={NPM: path})
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)
    _assert_no_discount(finding, ContextInputs(as_of=date(2026, 12, 28), npm_lockfiles={NPM: path}))


def test_runtime_alias_declaration_uses_installation_slot(tmp_path):
    path = _write_npm(
        tmp_path / "lock.json",
        {
            "": {"dependencies": {"alias": "npm:@scope/runtime@1.0.0"}},
            "node_modules/alias": {"name": "@scope/runtime", "version": "1.0.0", "dev": True},
        },
    )
    finding = _finding("npm", "@scope/runtime", NPM)
    (result,) = classify_dependency_scopes([finding], npm_lockfiles={NPM: path})
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)


def test_development_dependency_chain_still_classified_as_development(tmp_path):
    path = _write_npm(
        tmp_path / "lock.json",
        {
            "": {"devDependencies": {"test": "1.0.0"}},
            "node_modules/test": {
                "version": "1.0.0",
                "dev": True,
                "dependencies": {"helper": "1.0.0"},
            },
            "node_modules/helper": {"version": "1.0.0", "dev": True},
        },
    )
    results = classify_dependency_scopes(
        [_finding("npm", name, NPM) for name in ("test", "helper")], npm_lockfiles={NPM: path}
    )
    assert [result.scope for result in results] == [DependencyScope.DEVELOPMENT] * 2


def test_distinct_versions_and_nearest_production_slot_do_not_invalidate_dev_slot(tmp_path):
    path = _write_npm(
        tmp_path / "lock.json",
        {
            "": {"dependencies": {"runtime": "1.0.0"}, "devDependencies": {"helper": "1.0.0"}},
            "node_modules/runtime": {"version": "1.0.0", "dependencies": {"helper": "2.0.0"}},
            "node_modules/helper": {"version": "1.0.0", "dev": True},
            "node_modules/runtime/node_modules/helper": {"version": "2.0.0"},
        },
    )
    results = classify_dependency_scopes(
        [_finding("npm", "helper", NPM, version) for version in ("1.0.0", "2.0.0")],
        npm_lockfiles={NPM: path},
    )
    assert [result.scope for result in results] == [
        DependencyScope.DEVELOPMENT,
        DependencyScope.PRODUCTION,
    ]


@pytest.mark.parametrize("link", [0, "", None, "false", []])
def test_malformed_npm_link_flag_is_not_treated_as_regular_package(tmp_path, link):
    path = _write_npm(
        tmp_path / "lock.json",
        {"": {}, "node_modules/x": {"version": "1.0.0", "dev": True, "link": link}},
    )
    findings = [_finding("npm", "x", NPM)]
    (role,) = classify_dependencies(findings, npm_lockfiles={NPM: path})
    (scope,) = classify_dependency_scopes(findings, npm_lockfiles={NPM: path})
    assert (role.role, role.reason) == (DependencyRole.UNKNOWN, RoleReason.INVALID_EVIDENCE)
    assert (scope.scope, scope.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)
    _assert_no_discount(
        findings[0], ContextInputs(as_of=date(2026, 12, 28), npm_lockfiles={NPM: path})
    )


def test_excessive_npm_slot_nesting_refused(tmp_path):
    location = "/".join(["node_modules/x"] * 129)
    path = _write_npm(tmp_path / "lock.json", {"": {}, location: {"version": "1.0.0", "dev": True}})
    (scope,) = classify_dependency_scopes([_finding("npm", "x", NPM)], npm_lockfiles={NPM: path})
    assert (scope.scope, scope.reason) == (
        DependencyScope.UNKNOWN,
        RoleReason.UNSUPPORTED_EVIDENCE,
    )


def test_mismatched_pip_resolver_version_cannot_prove_development_scope(tmp_path):
    production = FIXTURES / "production.json"
    data = json.loads((FIXTURES / "development.json").read_text(encoding="utf-8"))
    data["pip_version"] = "26.2"
    development = tmp_path / "development.json"
    development.write_text(json.dumps(data), encoding="utf-8")
    paired = {PYPI: PipScopeReports(production=production, development=development)}
    findings = [_finding("PyPI", name, PYPI) for name in ("example-runtime", "example-test")]
    runtime, test = classify_dependency_scopes(findings, pip_reports=paired)
    assert runtime.scope == DependencyScope.PRODUCTION
    assert (test.scope, test.reason) == (
        DependencyScope.UNKNOWN,
        ScopeReason.PIP_ENVIRONMENT_MISMATCH,
    )
    _assert_no_discount(
        findings[1],
        ContextInputs(as_of=date(2026, 12, 28), pip_scope_reports=paired),
    )


@pytest.mark.parametrize("version", [None, "", 26, {}])
def test_pip_scope_report_requires_valid_resolver_version(tmp_path, version):
    production = tmp_path / "production.json"
    data = json.loads((FIXTURES / "production.json").read_text(encoding="utf-8"))
    if version is None:
        del data["pip_version"]
    else:
        data["pip_version"] = version
    production.write_text(json.dumps(data), encoding="utf-8")
    (result,) = classify_dependency_scopes(
        [_finding("PyPI", "example-test", PYPI)],
        pip_reports={
            PYPI: PipScopeReports(production=production, development=FIXTURES / "development.json")
        },
    )
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)


@pytest.mark.parametrize("mode", ["empty", "contradictory"])
def test_equally_malformed_pip_environments_do_not_prove_development_scope(tmp_path, mode):
    paired = {}
    for name in ("production", "development"):
        data = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        if mode == "empty":
            data["environment"] = dict.fromkeys(data["environment"], "")
        else:
            data["environment"]["python_version"] = "3.11"
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paired[name] = path
    finding = _finding("PyPI", "example-test", PYPI)
    reports = {PYPI: PipScopeReports(**paired)}
    (scope,) = classify_dependency_scopes([finding], pip_reports=reports)
    assert (scope.scope, scope.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)
    _assert_no_discount(finding, ContextInputs(as_of=date(2026, 12, 28), pip_scope_reports=reports))


@pytest.mark.parametrize("evidence", [None, "report.json", [], 1])
def test_malformed_pip_scope_mapping_value_does_not_raise(evidence):
    (result,) = classify_dependency_scopes(
        [_finding("PyPI", "example-test", PYPI)], pip_reports={PYPI: evidence}
    )
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)


@pytest.mark.parametrize("modules", ["example_test", (1,), {"example_test": True}, ("",)])
@pytest.mark.parametrize("source", ["import e", "import example_test"])
def test_malformed_pypi_module_mapping_neither_claims_match_nor_negative(tmp_path, modules, source):
    path = tmp_path / "app.py"
    path.write_text(source, encoding="utf-8")
    (result,) = classify_imports(
        [_finding("PyPI", "example-test", PYPI)],
        source_groups={("PyPI", PYPI): {"app.py": path}},
        pypi_modules={"example-test": modules},
    )
    assert (result.status, result.reason) == (ImportStatus.UNKNOWN, "NO_IMPORT_MAPPING")


def test_malformed_source_labels_and_paths_are_incomplete_alongside_positive(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("import example_test", encoding="utf-8")
    scope = {
        ("PyPI", PYPI): {
            "valid.py": path,
            "bad.py": None,
            1: path,
            "surrogate\ud800.py": path,
            "c1-\u0085.py": path,
        }
    }
    findings = [_finding("PyPI", name, PYPI) for name in ("example-test", "missing")]
    positive, negative = classify_imports(
        findings,
        source_groups=scope,
        pypi_modules={"example-test": ("example_test",), "missing": ("missing",)},
    )
    assert positive.status == ImportStatus.IMPORTED
    assert positive.matched_files == ("valid.py",)
    assert negative.status == ImportStatus.UNKNOWN
    assert negative.reason == "INCOMPLETE_SOURCE_SCOPE"
    assert negative.incomplete_files == (
        "[invalid source label]",
        "[invalid source label]",
        "[invalid source label]",
        "bad.py",
    )


def test_non_mapping_source_group_and_missing_finding_location_are_not_known(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("import example_test", encoding="utf-8")
    malformed, missing = classify_imports(
        [_finding("PyPI", "example-test", source) for source in (PYPI, None)],
        source_groups={("PyPI", PYPI): [path], ("PyPI", None): {"app.py": path}},
        pypi_modules={"example-test": ("example_test",)},
    )
    assert (malformed.status, malformed.reason) == (
        ImportStatus.UNKNOWN,
        "INCOMPLETE_SOURCE_SCOPE",
    )
    assert (missing.status, missing.reason) == (ImportStatus.UNKNOWN, "NO_SOURCE_SCOPE")


@pytest.mark.parametrize("stdout", [b'{"example":true}', b'"example"', b"[1]", b"[null]"])
def test_unexpected_ecmascript_parser_output_never_counts_as_import(tmp_path, monkeypatch, stdout):
    path = tmp_path / "entry.mjs"
    path.write_text("const x = 1;", encoding="utf-8")
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 0, stdout=stdout)
    )
    (result,) = classify_imports(
        [_finding("npm", "example", NPM)],
        source_groups={("npm", NPM): {"entry.mjs": path}},
    )
    assert (result.status, result.reason) == (ImportStatus.UNKNOWN, "INCOMPLETE_SOURCE_SCOPE")
