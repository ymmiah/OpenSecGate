"""Native-only context precision: no score based on guessed import resolution."""
import shutil
from datetime import date
from pathlib import Path

import pytest

from opensecgate.context import EvidenceState
from opensecgate.decision import evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.import_context import ImportStatus, classify_imports
from opensecgate.integration import CombinedReport, ScanSummary
from opensecgate.models import Category, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]


def finding(name="example", ecosystem="PyPI", version="1.0"):
    return Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY,
                   severity=Severity.HIGH, rule_id="SYNTHETIC-CONTEXT",
                   message="Synthetic context.", package_ecosystem=ecosystem,
                   package_name=name, package_version=version,
                   file_path="requirements.txt" if ecosystem == "PyPI" else "package-lock.json")


def observe(tmp_path, item, source, inventory, mappings=None, extra=None):
    suffix = ".py" if item.package_ecosystem == "PyPI" else ".mjs"
    path = tmp_path / ("app" + suffix)
    path.write_text(source, encoding="utf-8")
    files = {path.name: path, **(extra or {})}
    groups = {(item.package_ecosystem, item.file_path): files}
    inventory = {item.file_path: set(inventory)}
    return classify_imports([item], source_groups=groups, pypi_modules=mappings,
                            native_package_inventory=inventory)[0], groups, inventory


@pytest.mark.parametrize(("source", "expected", "reason"), [
    ("import example", ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND"),
    ("from example import attribute", ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND"),
    ("# import example", ImportStatus.NO_STATIC_IMPORT, "NO_MATCH_IN_SUPPLIED_FILES"),
    ("importlib.import_module('example')", ImportStatus.UNKNOWN, "IMPORT_DYNAMIC_UNRESOLVED"),
    ("from importlib import import_module as load\nload('example')",
     ImportStatus.UNKNOWN, "IMPORT_DYNAMIC_UNRESOLVED"),
    ("__import__('example')", ImportStatus.UNKNOWN, "IMPORT_DYNAMIC_UNRESOLVED"),
    ("import example\n__import__('other')", ImportStatus.IMPORTED, "STATIC_IMPORT_FOUND"),
])
def test_native_python_observations(tmp_path, source, expected, reason):
    item = finding()
    observation, _, _ = observe(tmp_path, item, source, {("PyPI", "example", "1.0")},
                                {"example": ("example",)})
    assert observation.status == expected and observation.reason == reason


def test_exact_pin_missing_is_not_guessed(tmp_path):
    obs, _, _ = observe(tmp_path, finding(), "import example",
                        {("PyPI", "example", "2.0")}, {"example": ("example",)})
    assert obs.reason == "IMPORT_IDENTITY_UNVERIFIED" and obs.status == ImportStatus.UNKNOWN


def test_attribute_is_not_assumed_to_be_module(tmp_path):
    item = finding()
    result, groups, _ = observe(tmp_path, item, "from namespace import client",
                               {("PyPI", "example", "1.0")}, {"example": ("namespace.client",)})
    assert result.reason == "IMPORT_ATTRIBUTE_UNRESOLVED"
    # Historical replay behaviour intentionally remains unchanged.
    legacy = classify_imports([item], source_groups=groups,
                              pypi_modules={"example": ("namespace.client",)})[0]
    assert legacy.status == ImportStatus.IMPORTED


def test_exact_dotted_module_is_observed(tmp_path):
    obs, _, _ = observe(tmp_path, finding(), "import namespace.client",
                        {("PyPI", "example", "1.0")}, {"example": ("namespace.client",)})
    assert obs.status == ImportStatus.IMPORTED and obs.matched_files == ("app.py",)


def test_two_distributions_share_import_namespace(tmp_path):
    obs, _, _ = observe(tmp_path, finding(), "import namespace.client",
                        {("PyPI", "example", "1.0"), ("PyPI", "other", "2.0")},
                        {"example": ("namespace.client",), "other": ("namespace",)})
    assert obs.reason == "IMPORT_MODULE_AMBIGUOUS" and not obs.matched_files


def test_unrelated_scope_does_not_cause_namespace_collision(tmp_path):
    item = finding()
    obs, _, _ = observe(tmp_path, item, "import namespace.client", {("PyPI", "example", "1.0")},
                        {"example": ("namespace.client",), "other": ("namespace",)})
    assert obs.status == ImportStatus.IMPORTED


@pytest.mark.parametrize("local", ["example.py", "src/example/__init__.py", "src/example/parts.py"])
def test_local_source_could_shadow_dependency(tmp_path, local):
    shadow = tmp_path / local
    shadow.parent.mkdir(parents=True, exist_ok=True)
    shadow.write_text("# local source")
    obs, _, _ = observe(tmp_path, finding(), "import example",
                        {("PyPI", "example", "1.0")}, {"example": ("example",)}, {local: shadow})
    assert obs.reason == "IMPORT_LOCAL_SHADOW_POSSIBLE" and not obs.matched_files


@pytest.mark.skipif(shutil.which("node") is None, reason="Node parser required")
@pytest.mark.parametrize(("source", "versions", "reason"), [
    ("import 'example';", ("1.0",), "STATIC_IMPORT_FOUND"),
    ("import 'example';", ("1.0", "2.0"), "IMPORT_VERSION_AMBIGUOUS"),
    ("const x = require('example');", ("1.0",), "IMPORT_DYNAMIC_UNRESOLVED"),
    ("const later = () => import('example');", ("1.0",), "IMPORT_DYNAMIC_UNRESOLVED"),
    ("// nothing to import", ("1.0",), "NO_MATCH_IN_SUPPLIED_FILES"),
])
def test_native_npm_version_and_import_syntax(tmp_path, source, versions, reason):
    item = finding(ecosystem="npm")
    obs, _, _ = observe(tmp_path, item, source, {("npm", "example", v) for v in versions})
    assert obs.reason == reason


def test_unknown_context_is_valid_and_has_no_import_score(tmp_path):
    item = finding()
    obs, groups, inventory = observe(tmp_path, item, "from namespace import client",
                                    {("PyPI", "example", "1.0")}, {"example": ("namespace.client",)})
    assert obs.status == ImportStatus.UNKNOWN
    scans = tuple(ScanSummary(s, "1.0.0", 1 if s == Scanner.OSV else 0, ScanStatus.SUCCESS,
                              None, (0,) if s == Scanner.OSV else ()) for s in Scanner)
    enriched = enrich_report(CombinedReport(scans, (item,), ()), inputs=ContextInputs(
        as_of=date(2026, 12, 29), source_groups=groups, native_import_locations=True,
        pypi_modules={"example": ("namespace.client",)}, native_package_inventory=inventory))
    context = enriched.contexts[0]
    assert context.source_import.state == EvidenceState.UNKNOWN
    assert not context.source_import_files
    report = evaluate_report(enriched, load_policy(ROOT / "policy.yml"))
    assert report.input_valid
    assert next(c.points for c in report.findings[0].contributions if c.signal == "source_import") == 0
    from opensecgate.reporting import render_json
    assert "imported attribute might be a submodule" in render_json(report, enriched.scan_report)


def test_python_verified_statement_lines_and_no_javascript_guess(tmp_path):
    item = finding()
    obs, groups, inventory = observe(tmp_path, item, "# intro\nimport example\n\nfrom example import thing",
                                    {("PyPI", "example", "1.0")}, {"example": ("example",)})
    assert obs.matched_sites == (("app.py", 2),)
    scans = tuple(ScanSummary(s, "1.0.0", 1 if s == Scanner.OSV else 0, ScanStatus.SUCCESS,
                              None, (0,) if s == Scanner.OSV else ()) for s in Scanner)
    enriched = enrich_report(CombinedReport(scans, (item,), ()), inputs=ContextInputs(
        as_of=date(2026, 12, 29), source_groups=groups, native_import_locations=True,
        pypi_modules={"example": ("example",)}, native_package_inventory=inventory))
    report = evaluate_report(enriched, load_policy(ROOT / "policy.yml"))
    assert report.input_valid
    assert report.findings[0].context.source_import_sites == (("app.py", 2),)
    from opensecgate.reporting import render_json
    assert "First checked import statement per file: app.py:2." in render_json(report, enriched.scan_report)
    from dataclasses import replace
    for forged in ((("other.py", 2),), (("app.py", 0),), (("app.py", True),),
                   (("app.py", 2), ("app.py", 2))):
        altered = replace(enriched, contexts=(replace(enriched.contexts[0], source_import_sites=forged),))
        assert not evaluate_report(altered, load_policy(ROOT / "policy.yml")).input_valid
