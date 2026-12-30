import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from opensecgate.dependency_path import observe_dependency_path, validate_dependency_path
from opensecgate.models import Category, Finding, Scanner, Severity


def finding(name="vulnerable", version="1.0.0", ecosystem="npm", path="package-lock.json"):
    return Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY, rule_id="TEST-1",
                   severity=Severity.HIGH, message="Synthetic", file_path=path,
                   package_ecosystem=ecosystem, package_name=name, package_version=version)


def write_lock(root, packages):
    (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))


def test_hoisted_dependency_chain(tmp_path):
    write_lock(tmp_path, {
        "": {"dependencies": {"parent": "^2.0.0"}},
        "node_modules/parent": {"version": "2.1.0", "dependencies": {"vulnerable": "1.0.0"}},
        "node_modules/vulnerable": {"version": "1.0.0"},
    })
    f = finding()
    fact = observe_dependency_path(f, tmp_path, SimpleNamespace())
    assert [(s.name, s.version) for s in fact.steps] == [
        ("parent", "2.1.0"), ("vulnerable", "1.0.0")
    ]
    validate_dependency_path(fact, f)
    with pytest.raises(ValueError):
        validate_dependency_path(fact, finding(version="2.0.0"))


def test_nested_exact_slot_precedes_hoisted_version(tmp_path):
    write_lock(tmp_path, {
        "": {"dependencies": {"parent": "2.0.0"}},
        "node_modules/parent": {"version": "2.0.0", "dependencies": {"vulnerable": "*"}},
        "node_modules/vulnerable": {"version": "1.0.0"},
        "node_modules/parent/node_modules/vulnerable": {"version": "2.0.0"},
    })
    assert observe_dependency_path(finding(), tmp_path, SimpleNamespace()) is None
    fact = observe_dependency_path(finding(version="2.0.0"), tmp_path, SimpleNamespace())
    assert len(fact.steps) == 2


def test_orphan_and_alias_remain_unknown(tmp_path):
    write_lock(tmp_path, {"": {}, "node_modules/vulnerable": {"version": "1.0.0"}})
    assert observe_dependency_path(finding(), tmp_path, SimpleNamespace()) is None
    write_lock(tmp_path, {
        "": {"dependencies": {"alias": "npm:vulnerable@1.0.0"}},
        "node_modules/alias": {"name": "vulnerable", "version": "1.0.0"},
    })
    assert observe_dependency_path(finding(), tmp_path, SimpleNamespace()) is None


def test_python_only_corroborated_runtime_direct(tmp_path):
    f = finding("example", "1.0", "PyPI", "requirements.txt")
    snapshot = SimpleNamespace(python_runtime={"requirements.txt": {("example", "1.0")}})
    fact = observe_dependency_path(f, tmp_path, snapshot)
    validate_dependency_path(fact, f)
    assert fact.evidence == "PYPI_DECLARED_RUNTIME_DIRECT"
    assert observe_dependency_path(f, tmp_path, SimpleNamespace(python_runtime={})) is None
    with pytest.raises(ValueError):
        validate_dependency_path(replace(fact, evidence="made-up"), f)

