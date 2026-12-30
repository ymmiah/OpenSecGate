"""Professional report order, compact evidence, and fail-closed clarity."""
from datetime import date
from pathlib import Path

from test_integration import reports
from test_native_import_precision import finding, observe
from test_reporting import evaluate

from opensecgate.decision import evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import CombinedReport, ScanSummary, combine_reports
from opensecgate.models import Scanner, ScanStatus
from opensecgate.policy import load_policy
from opensecgate.reporting import render_html, render_json

ROOT = Path(__file__).resolve().parents[1]


def test_priority_and_details_precede_technical_appendices():
    scan = combine_reports(reports())
    report = evaluate(scan, load_policy(ROOT / "policy.yml"))
    before = render_json(report, scan)
    html = render_html(report, scan)
    assert html.index("Start here: findings to review") < html.index("Technical evidence and decision trace")
    assert html.index("What to do") < html.index("Issue register")
    assert '<details class="audit">' in html and '<details class="audit" open' not in html
    assert 'class="metric gate-metric"' not in html
    assert '<th scope="col">#</th>' in html
    assert 'class="finding-ref" scope="row"' in html
    assert render_json(report, scan) == before


def test_incomplete_shows_operational_problem_before_register():
    scan = combine_reports(reports("clean")[:-1])
    html = render_html(evaluate(scan, load_policy(ROOT / "policy.yml")), scan)
    assert html.index("Evidence to resolve before proceeding") < html.index("Start here: findings to review")
    assert "Evaluation blocked: evidence incomplete or invalid" in html
    assert "No findings were reported by the four successful" not in html


def test_verified_native_import_visible_as_short_fact(tmp_path):
    item = finding()
    _, groups, inventory = observe(tmp_path, item, "# fixture only\n\nimport example",
                                  {("PyPI", "example", "1.0")}, {"example": ("example",)})
    scans = tuple(ScanSummary(s, "1.0.0", int(s == Scanner.OSV), ScanStatus.SUCCESS,
                              None, (0,) if s == Scanner.OSV else ()) for s in Scanner)
    scan = CombinedReport(scans, (item,), ())
    enriched = enrich_report(scan, inputs=ContextInputs(
        as_of=date(2026, 12, 29), source_groups=groups, native_import_locations=True,
        pypi_modules={"example": ("example",)}, native_package_inventory=inventory))
    result = evaluate_report(enriched, load_policy(ROOT / "policy.yml"))
    assert result.input_valid
    html = render_html(result, scan)
    assert "1 evaluated finding</span>" in html
    assert "Source use" in html and "Static import observed at app.py:3." in html
    assert "Runtime reachability is not proven." in html
    assert html.index("Static import at app.py:3.") < html.index("Technical evidence and decision trace")
    assert "Known exploitation" in html and "Unknown" in html
