import json
from pathlib import Path

import pytest

from opensecgate.dependency_context import (
    DependencyScope,
    PipScopeReports,
    RoleReason,
    ScopeReason,
    classify_dependencies,
    classify_dependency_scopes,
)
from opensecgate.models import Category, Finding, Scanner, Severity

FIXTURES = Path(__file__).parent / "fixtures/dependency_scope"
PRODUCTION = FIXTURES / "production.json"
DEVELOPMENT = FIXTURES / "development.json"
NPM = "web/package-lock.json"
PYPI = "api/requirements.txt"


def finding(ecosystem, source, name, version="1.0.0"):
    return Finding(
        scanner=Scanner.OSV,
        rule_id="SYNTHETIC-TEST",
        category=Category.DEPENDENCY,
        severity=Severity.MEDIUM,
        message="Synthetic dependency evidence.",
        file_path=source,
        package_ecosystem=ecosystem,
        package_name=name,
        package_version=version,
    )


def test_captured_resolutions_and_independent_relationships():
    findings = [
        finding(ecosystem, source, name)
        for ecosystem, source in (("npm", NPM), ("PyPI", PYPI))
        for name in ("example-runtime", "example-test", "example-helper")
    ]
    lockfiles = {NPM: FIXTURES / "package-lock.json"}
    scopes = classify_dependency_scopes(
        findings,
        npm_lockfiles=lockfiles,
        pip_reports={PYPI: PipScopeReports(production=PRODUCTION, development=DEVELOPMENT)},
    )
    assert [(r.scope, r.reason) for r in scopes] == [
        (DependencyScope.PRODUCTION, ScopeReason.NPM_PRODUCTION_ENTRY),
        (DependencyScope.DEVELOPMENT, ScopeReason.NPM_DEVELOPMENT_ONLY),
        (DependencyScope.DEVELOPMENT, ScopeReason.NPM_DEVELOPMENT_ONLY),
        (DependencyScope.PRODUCTION, ScopeReason.PIP_PRODUCTION_REPORT),
        (DependencyScope.DEVELOPMENT, ScopeReason.PIP_DEVELOPMENT_ONLY),
        (DependencyScope.DEVELOPMENT, ScopeReason.PIP_DEVELOPMENT_ONLY),
    ]
    relationships = classify_dependencies(
        findings, npm_lockfiles=lockfiles, pip_reports={PYPI: DEVELOPMENT}
    )
    assert [r.role.value for r in relationships] == ["DIRECT", "DIRECT", "TRANSITIVE"] * 2
    assert [r.finding_id for r in scopes] == [r.finding_id for r in relationships]
    assert scopes[-1].to_dict() == {
        "finding_id": findings[-1].finding_id,
        "source_path": PYPI,
        "scope": "DEVELOPMENT",
        "reason": "PIP_DEVELOPMENT_ONLY",
    }


@pytest.mark.parametrize("lock_version", [2, 3])
def test_npm_optional_scope_and_distinct_installation_versions(tmp_path, lock_version):
    path = tmp_path / "lock.json"
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": lock_version,
                "packages": {
                    "": {},
                    "node_modules/shared": {"version": "2.0.0", "devOptional": True},
                    "node_modules/test/node_modules/shared": {"version": "1.0.0", "dev": True},
                    "node_modules/other/node_modules/shared": {"version": "2.0.0", "dev": True},
                    "node_modules/test-helper": {"version": "1.0.0", "dev": True, "optional": True},
                },
            }
        )
    )
    results = classify_dependency_scopes(
        [finding("npm", NPM, "shared", v) for v in ("1.0.0", "2.0.0", "3.0.0")]
        + [finding("npm", NPM, "test-helper")],
        npm_lockfiles={NPM: path},
    )
    assert [r.scope for r in results] == [
        DependencyScope.DEVELOPMENT,
        DependencyScope.PRODUCTION,
        DependencyScope.UNKNOWN,
        DependencyScope.DEVELOPMENT,
    ]
    assert results[2].reason == RoleReason.PACKAGE_VERSION_NOT_FOUND


@pytest.mark.parametrize(
    "flags", [{"dev": "false"}, {"devOptional": 1}, {"dev": True, "devOptional": True}]
)
def test_invalid_npm_flags_do_not_produce_context(tmp_path, flags):
    path = tmp_path / "lock.json"
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {"": {}, "node_modules/shared": {"version": "1.0.0", **flags}},
            }
        )
    )
    (result,) = classify_dependency_scopes(
        [finding("npm", NPM, "shared")], npm_lockfiles={NPM: path}
    )
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, RoleReason.INVALID_EVIDENCE)


@pytest.mark.parametrize("case", ["missing", "invalid", "unsupported", "unreadable"])
def test_development_requires_usable_production_evidence(tmp_path, case):
    path = tmp_path / "production.json"
    sources = {
        "missing": (None, RoleReason.MISSING_EVIDENCE),
        "invalid": (path, RoleReason.INVALID_EVIDENCE),
        "unsupported": (path, RoleReason.UNSUPPORTED_EVIDENCE),
        "unreadable": (path, RoleReason.UNREADABLE_EVIDENCE),
    }
    if case == "invalid":
        path.write_text('{"version":"1","install":[]}')
    if case == "unsupported":
        path.write_text('{"version":"2"}')
    production, diagnostic = sources[case]
    (result,) = classify_dependency_scopes(
        [finding("PyPI", PYPI, "example-helper")],
        pip_reports={PYPI: PipScopeReports(production=production, development=DEVELOPMENT)},
    )
    assert (result.scope, result.reason) == (DependencyScope.UNKNOWN, diagnostic)


def test_mismatched_pip_environments_preserve_confirmed_production(tmp_path):
    path = tmp_path / "development.json"
    report = json.loads(DEVELOPMENT.read_text())
    report["environment"]["python_version"] = "3.11"
    path.write_text(json.dumps(report))
    runtime, helper = classify_dependency_scopes(
        [finding("PyPI", PYPI, name) for name in ("Example_Runtime", "example-helper")],
        pip_reports={PYPI: PipScopeReports(production=PRODUCTION, development=path)},
    )
    assert runtime.scope == DependencyScope.PRODUCTION
    assert (helper.scope, helper.reason) == (
        DependencyScope.UNKNOWN,
        ScopeReason.PIP_ENVIRONMENT_MISMATCH,
    )


def test_pip_empty_production_and_a_different_source(tmp_path):
    path = tmp_path / "empty.json"
    report = json.loads(PRODUCTION.read_text())
    report["install"] = []
    path.write_text(json.dumps(report))
    dev, missing, different = classify_dependency_scopes(
        [
            finding("PyPI", PYPI, "example-test"),
            finding("PyPI", PYPI, "example-test", "2.0.0"),
            finding("PyPI", "other/requirements.txt", "example-test"),
        ],
        pip_reports={PYPI: PipScopeReports(production=path, development=DEVELOPMENT)},
    )
    assert dev.scope == DependencyScope.DEVELOPMENT
    assert missing.reason == RoleReason.PACKAGE_VERSION_NOT_FOUND
    assert different.reason == RoleReason.MISSING_EVIDENCE


def test_production_report_is_sufficient_for_positive_production_evidence():
    runtime, helper = classify_dependency_scopes(
        [finding("PyPI", PYPI, name) for name in ("example-runtime", "example-helper")],
        pip_reports={PYPI: PipScopeReports(production=PRODUCTION)},
    )
    assert runtime.scope == DependencyScope.PRODUCTION
    assert (helper.scope, helper.reason) == (DependencyScope.UNKNOWN, RoleReason.MISSING_EVIDENCE)
