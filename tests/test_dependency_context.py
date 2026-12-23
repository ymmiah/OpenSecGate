import json
from pathlib import Path

import pytest

from opensecgate.adapters.osv import read_osv_json
from opensecgate.dependency_context import DependencyRole, RoleReason, classify_dependencies
from opensecgate.models import Category, Finding, Scanner, Severity

FIXTURES = Path(__file__).parent / "fixtures" / "dependency_context"
NPM_PATH = "app/package-lock.json"
PYPI_PATH = "services/api/requirements.txt"


def dependency(ecosystem, name, version="1.0.0", source=None):
    if source is None:
        source = NPM_PATH if ecosystem == "npm" else PYPI_PATH
    return Finding(
        scanner=Scanner.OSV,
        rule_id="SYNTHETIC-ADVISORY",
        category=Category.DEPENDENCY,
        severity=Severity.MEDIUM,
        message="Synthetic dependency finding.",
        file_path=source,
        package_ecosystem=ecosystem,
        package_name=name,
        package_version=version,
    )


def test_real_resolver_outputs_and_unchanged_finding_identity():
    findings = (
        dependency("npm", "example-ui"),
        dependency("npm", "example-format"),
        dependency("PyPI", "example_ui"),
        dependency("PyPI", "EXAMPLE.FORMAT"),
    )
    original = [f.to_dict() for f in findings]
    results = classify_dependencies(
        findings,
        npm_lockfiles={NPM_PATH: FIXTURES / "package-lock.json"},
        pip_reports={PYPI_PATH: FIXTURES / "pip-report.json"},
    )
    assert [(r.role, r.reason) for r in results] == [
        (DependencyRole.DIRECT, RoleReason.NPM_ROOT_DECLARATION),
        (DependencyRole.TRANSITIVE, RoleReason.NPM_INDIRECT_ENTRY),
        (DependencyRole.DIRECT, RoleReason.PIP_REQUESTED),
        (DependencyRole.TRANSITIVE, RoleReason.PIP_RESOLVED),
    ]
    assert [r.finding_id for r in results] == [f.finding_id for f in findings]
    assert results[3].to_dict() == {
        "finding_id": findings[3].finding_id,
        "source_path": PYPI_PATH,
        "role": "TRANSITIVE",
        "reason": "PIP_RESOLVED",
    }
    assert [f.to_dict() for f in findings] == original


def test_npm_matches_the_exact_affected_version(tmp_path):
    path = tmp_path / "npm-lock.json"
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": 2,
                "packages": {
                    "": {"dependencies": {"@scope/util": "2", "alias": "npm:other@1"}},
                    "node_modules/@scope/util": {"version": "2.0.0"},
                    "node_modules/lib/node_modules/@scope/util": {"version": "1.0.0"},
                    "node_modules/alias": {"name": "other", "version": "1.0.0"},
                    "node_modules/lib/node_modules/other": {"version": "1.0.0"},
                },
            }
        )
    )
    results = classify_dependencies(
        [
            dependency("npm", "@scope/util", "1.0.0"),
            dependency("npm", "@scope/util", "2.0.0"),
            dependency("npm", "other"),
            dependency("npm", "@scope/util", "3.0.0"),
        ],
        npm_lockfiles={NPM_PATH: path},
    )
    assert [r.role for r in results] == [
        DependencyRole.TRANSITIVE,
        DependencyRole.DIRECT,
        DependencyRole.DIRECT,
        DependencyRole.UNKNOWN,
    ]
    assert results[-1].reason == RoleReason.PACKAGE_VERSION_NOT_FOUND


@pytest.mark.parametrize("field", ["devDependencies", "optionalDependencies", "peerDependencies"])
def test_npm_other_root_declarations_count_as_direct(tmp_path, field):
    path = tmp_path / "lock.json"
    path.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {field: {"example-ui": "1"}},
                    "node_modules/example-ui": {"version": "1.0.0"},
                },
            }
        )
    )
    (result,) = classify_dependencies(
        [dependency("npm", "example-ui")], npm_lockfiles={NPM_PATH: path}
    )
    assert result.role == DependencyRole.DIRECT


@pytest.mark.parametrize(
    ("ecosystem", "name", "fixture"),
    [("npm", "example-ui", "package-lock.json"), ("PyPI", "Example-UI", "pip-report.json")],
)
def test_source_pairing_and_version_mismatch(ecosystem, name, fixture):
    different_source = "other/lock"
    paired = {"different/lock": FIXTURES / fixture}
    (result,) = classify_dependencies(
        [dependency(ecosystem, name, source=different_source)],
        npm_lockfiles=paired,
        pip_reports=paired,
    )
    assert result.role == DependencyRole.UNKNOWN
    assert result.reason == RoleReason.MISSING_EVIDENCE
    paired[different_source] = FIXTURES / fixture
    (result,) = classify_dependencies(
        [dependency(ecosystem, name, version="9.9.9", source=different_source)],
        npm_lockfiles=paired,
        pip_reports=paired,
    )
    assert result.reason == RoleReason.PACKAGE_VERSION_NOT_FOUND


@pytest.mark.parametrize(
    ("ecosystem", "content", "reason"),
    [
        ("npm", '{"lockfileVersion":1}', RoleReason.UNSUPPORTED_EVIDENCE),
        (
            "npm",
            '{"lockfileVersion":3,"packages":{"":{"workspaces":["apps/*"]}}}',
            RoleReason.UNSUPPORTED_EVIDENCE,
        ),
        ("npm", '{"lockfileVersion":3,"packages":{}}', RoleReason.INVALID_EVIDENCE),
        ("npm", '{"lockfileVersion":3,"lockfileVersion":2}', RoleReason.INVALID_EVIDENCE),
        (
            "npm",
            '{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"link":true}}}',
            RoleReason.UNSUPPORTED_EVIDENCE,
        ),
        ("PyPI", '{"version":"2","install":[]}', RoleReason.UNSUPPORTED_EVIDENCE),
        (
            "PyPI",
            """{"version":"1","install":[
            {"metadata":{"name":"demo","version":"1.0.0"},"is_direct":true}]}""",
            RoleReason.INVALID_EVIDENCE,
        ),
        (
            "PyPI",
            """{"version":"1","install":[
            {"metadata":{"name":"demo","version":"1.0.0"},"requested":"false"}]}""",
            RoleReason.INVALID_EVIDENCE,
        ),
        (
            "PyPI",
            """{"version":"1","install":[
            {"metadata":{"name":"demo","version":"1.0.0"},"requested":true},
            {"metadata":{"name":"Demo","version":"1.0.0"},"requested":false}]}""",
            RoleReason.INVALID_EVIDENCE,
        ),
        ("PyPI", "demo==1.0.0", RoleReason.INVALID_EVIDENCE),
    ],
)
def test_invalid_or_unsupported_evidence(ecosystem, content, reason, tmp_path):
    path = tmp_path / "report.json"
    path.write_text(content)
    (result,) = classify_dependencies(
        [dependency(ecosystem, "demo")],
        npm_lockfiles={NPM_PATH: path},
        pip_reports={PYPI_PATH: path},
    )
    assert result.role == DependencyRole.UNKNOWN
    assert result.reason == reason


def test_unreadable_report_preserves_a_neighbouring_result(tmp_path):
    results = classify_dependencies(
        [dependency("npm", "example-ui"), dependency("PyPI", "Example-Format")],
        npm_lockfiles={NPM_PATH: tmp_path / "missing"},
        pip_reports={PYPI_PATH: FIXTURES / "pip-report.json"},
    )
    assert [(r.role, r.reason) for r in results] == [
        (DependencyRole.UNKNOWN, RoleReason.UNREADABLE_EVIDENCE),
        (DependencyRole.TRANSITIVE, RoleReason.PIP_RESOLVED),
    ]


def test_missing_location_and_non_dependency_findings():
    no_location = Finding(
        scanner=Scanner.OSV,
        rule_id="TEST",
        category=Category.DEPENDENCY,
        severity=Severity.UNKNOWN,
        message="No source location.",
        package_ecosystem="PyPI",
        package_name="example-ui",
        package_version="1.0.0",
    )
    source_code = Finding(
        scanner=Scanner.SEMGREP,
        rule_id="TEST",
        category=Category.CODE,
        severity=Severity.INFO,
        message="Synthetic code finding.",
    )
    (result,) = classify_dependencies([source_code, no_location])
    assert result.role == DependencyRole.UNKNOWN
    assert result.reason == RoleReason.MISSING_SOURCE


def test_existing_osv_adapter_output():
    outcome = read_osv_json(FIXTURES.parent / "osv/positive.json", exit_code=1)
    contexts = classify_dependencies(outcome.findings)
    assert len(contexts) == len(outcome.findings) == 9
    assert all(r.role == DependencyRole.UNKNOWN for r in contexts)
    assert [r.finding_id for r in contexts] == [f.finding_id for f in outcome.findings]
