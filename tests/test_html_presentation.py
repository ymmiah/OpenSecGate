"""HTML only: presentation safety, source fidelity, uncertainty and accessibility."""
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import pytest
from test_integration import reports
from test_reporting import evaluate

from opensecgate.integration import combine_reports
from opensecgate.models import Severity
from opensecgate.policy import load_policy
from opensecgate.reporting import render_html, render_json


@pytest.fixture
def policy():
    return load_policy(Path(__file__).resolve().parents[1] / 'policy.yml')


@pytest.fixture
def positive(policy):
    scan = combine_reports(reports())
    return evaluate(scan, policy), scan


@pytest.fixture
def clean(policy):
    scan = combine_reports(reports('clean'))
    return evaluate(scan, policy), scan

class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.attributes = []
        self.ids = []
        self.feed(html)
    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes += attrs
        self.ids.extend(value for name, value in attrs if name == "id")

def test_offline_document_and_mobile_print(positive):
    report, scan = positive
    html = render_html(report, scan)
    page = Page(html)
    assert not {"script","img","iframe","object","a","link","form","video","embed"} & set(page.tags)
    assert all(not name.startswith("on") and name not in {"href","src","action"}
               for name, _ in page.attributes)
    assert "default-src 'none'" in html and 'lang="en-GB"' in html
    assert "@media print" in html and "@page{size:A4" in html
    assert "@media(max-width:730px)" in html and "overflow-x:auto" in html
    assert len(page.ids) == len(set(page.ids)) == len(report.findings)
    assert html.count('<h1>') == 1
    assert 'scope="col"' in html and 'scope="row"' in html and "caption" in page.tags

def test_positive_actual_saved_findings(positive):
    report, scan = positive
    html = render_html(report, scan)
    assert html.count('<article class="finding"') == 13
    assert "Scanner execution: 4 of 4 successful" in html
    assert "Saved or unpaired evidence; no new live scan established." in html
    assert "Policy decision / score" in html and "Scanner severity" in html
    for row in scan.findings:
        assert row.finding_id in html and row.rule_id in html
    for label in ("Location", "What is the risk?", "Evidence confidence",
                  "What to do", "How to check the fix",
                  "Decision rationale", "Unknown applicable evidence"):
        assert label in html
    assert "Context completeness" in html
    assert "A weighted score is not the probability of exploitation." in html
    assert "not proof that code is secure" in html

def test_clean_separates_coverage_and_finding_status(clean):
    report, scan = clean
    html = render_html(report, scan)
    assert "Continue under the evaluated policy" in html
    assert "Scanner execution: 4 of 4 successful" in html
    assert "All four scanner sources reported no findings in the supplied scope." in html
    assert "No findings were reported by the four successful scanner sources in this scope." in html
    assert "<article" not in html

def test_partial_never_calls_empty_report_clean(policy):
    scan = combine_reports(reports("clean")[:-1])
    html = render_html(evaluate(scan, policy), scan)
    assert "Evaluation blocked: evidence incomplete or invalid" in html
    assert "This is an operational block." in html
    assert "Scanner execution: 3 of 4 successful" in html
    assert "No findings were reported by the four successful" not in html
    assert "No evaluated findings available." in html

def test_low_severity_pass_not_clean(policy):
    batch = reports("clean"); batch[0] = reports()[0]
    scan = combine_reports(batch)
    scan = replace(scan, findings=tuple(replace(f,severity=Severity.LOW) for f in scan.findings))
    html = render_html(evaluate(scan,policy),scan)
    assert "not a clean scan" in html
    assert 'Policy <span class="badge gate-pass">PASS' in html
    assert 'Scanner severity <span class="badge severity-low">LOW' in html

def test_unpaired_context_is_not_claimed_complete(positive):
    report,_ = positive
    html=render_html(report)
    assert "Paired scanner source details not supplied." in html
    assert "Source and context facts are unpaired; do not infer completeness." in html
    assert "No paired context completeness data available." in html
    assert "No applicable unknown context signals recorded in this decision." not in html

def test_html_rejects_raw_scanner_text_and_escapes_unicode(policy):
    batch=reports("clean"); batch[0]=reports()[0]
    scan=combine_reports(batch)
    f=replace(scan.findings[0],file_path="folder/<script>x</script>\u202ename.py",
              message="DONT_EXPORT_RAW_SCANNER_MESSAGE",line_number=4,column_number=2,
              metadata={})
    scan=replace(scan,findings=(f,))
    report=evaluate(scan,policy)
    html=render_html(report,scan)
    assert "<script>" not in html and "DONT_EXPORT_RAW_SCANNER_MESSAGE" not in html
    assert "&lt;script&gt;x&lt;/script&gt;" in html
    assert "\u202e" not in html and r"\u202e" in html
    assert "name.py:4:2" in html

def test_missing_source_location_stays_unknown(policy):
    batch=reports("clean"); batch[0]=reports()[0]
    scan=combine_reports(batch)
    f=replace(scan.findings[0],file_path=None,line_number=None,column_number=None,metadata={})
    scan=replace(scan,findings=(f,))
    html=render_html(evaluate(scan,policy),scan)
    assert "Location unknown" in html

def test_invalid_osv_database_status_not_rendered(positive):
    report,scan=positive
    from opensecgate.reporting import ReportValidationError
    with pytest.raises(ReportValidationError):
        render_html(report,scan,databases=[{"ecosystem":"PyPI","status":"<script>"}])

def test_repeatable_and_no_machine_output_mutation(positive):
    report,scan=positive
    before=render_json(report,scan)
    assert render_html(report,scan)==render_html(report,scan)
    assert render_json(report,scan)==before

