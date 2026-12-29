"""Exercise the public Stage 5 renderers using the existing synthetic evidence."""

import json
from dataclasses import replace
from datetime import date
from html.parser import HTMLParser
from pathlib import Path

import pytest
from test_integration import reports

from opensecgate.decision import (
    Decision,
    DecisionReason,
    DecisionReport,
    evaluate_policy_file,
    evaluate_report,
)
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import combine_reports
from opensecgate.models import Category, Severity
from opensecgate.policy import load_policy
from opensecgate.reporting import (
    ReportValidationError,
    render_html,
    render_json,
    render_sarif,
    render_summary,
    render_text,
)

ROOT = Path(__file__).resolve().parents[1]
DAY = date(2026, 12, 23)
RENDERERS = (render_json, render_text, render_summary, render_html, render_sarif)


@pytest.fixture
def policy():
    return load_policy(ROOT / "policy.yml")


def evaluate(scan, policy):
    return evaluate_report(enrich_report(scan, inputs=ContextInputs(as_of=DAY)), policy)


@pytest.fixture
def positive(policy):
    scan = combine_reports(reports())
    return evaluate(scan, policy), scan


@pytest.fixture
def clean(policy):
    scan = combine_reports(reports("clean"))
    return evaluate(scan, policy), scan


@pytest.mark.parametrize("renderer", RENDERERS)
def test_reports_are_repeatable(positive, renderer):
    report, scan = positive
    first = renderer(report, scan)
    assert first.endswith("\n")
    assert first == renderer(report, scan)
    assert "OPENSECGATE_SYNTHETIC_MARKER" not in first
    assert "REDACTED" not in first
    assert str(ROOT) not in first


def test_json_preserves_paired_source_and_context(positive):
    report, scan = positive
    payload = json.loads(render_json(report, scan))
    assert payload["schema_version"] == 1
    assert payload["decision"] == report.decision.value
    assert payload["scan_status"] == "SUCCESS"
    assert payload["input_valid"] and not payload["is_clean"]
    assert payload["source_details_included"]
    assert payload["policy_digest"] == report.policy_digest
    assert len(payload["scans"]) == 4
    assert len(payload["findings"]) == 13
    for i, (item, finding, decision) in enumerate(
        zip(payload["findings"], scan.findings, report.findings, strict=True)
    ):
        assert item["position"] == i
        assert item["finding_id"] == finding.finding_id
        assert item["category"] == finding.category.value
        assert item["severity"] == finding.severity.value
        assert item["source"]["scanner"] == finding.scanner.value
        assert item["source"]["rule_id"] == finding.rule_id
        assert item["source"]["file_path"] == finding.file_path
        assert item["source"]["line_number"] == finding.line_number
        assert item["score"] == decision.score
        assert item["raw_score"] == decision.raw_score
        assert item["context"] == json.loads(json.dumps(decision.context.to_dict()))
        assert item["reasons"]
        assert item["unknown_evidence"] == list(decision.unknown_evidence)


def test_unpaired_report_omits_location_and_context(positive):
    report, _ = positive
    payload = json.loads(render_json(report))
    assert not payload["source_details_included"]
    assert all(item["source"] is None and item["context"] is None for item in payload["findings"])
    assert "Paired scanner source details not supplied." in render_text(report)
    assert all("locations" not in r for r in json.loads(render_sarif(report))["runs"][0]["results"])


def test_clean_success_is_not_an_exploitability_claim(clean):
    report, scan = clean
    text = render_text(report, scan)
    assert "Decision: PASS" in text
    assert "All four scanner sources reported no findings" in text
    assert "not proof that code is secure" in text
    payload = json.loads(render_json(report, scan))
    assert payload["is_clean"] and payload["scan_is_clean"] and not payload["findings"]
    assert json.loads(render_sarif(report, scan))["runs"][0]["invocations"] == [
        {"executionSuccessful": True}
    ]


def test_low_finding_pass_not_same_as_clean(policy):
    batch = reports("clean")
    batch[0] = reports()[0]
    scan = combine_reports(batch)
    findings = tuple(replace(item, severity=Severity.LOW) for item in scan.findings)
    scan = replace(scan, findings=findings)
    result = evaluate(scan, policy)
    assert result.decision == Decision.PASS and not result.is_clean
    assert "not a clean scan" in render_text(result, scan)
    payload = json.loads(render_json(result, scan))
    assert payload["decision"] == "PASS" and not payload["is_clean"]
    assert len(payload["findings"]) == 1


def test_partial_and_no_findings_does_not_render_false_clean(policy):
    scan = combine_reports(reports("clean")[:-1])
    report = evaluate(scan, policy)
    assert report.decision == Decision.BLOCK
    payload = json.loads(render_json(report, scan))
    assert payload["scan_status"] == "PARTIAL" and not payload["is_clean"]
    assert payload["input_valid"] and not payload["findings"]
    text = render_text(report, scan)
    assert "Scanner evidence is incomplete or failed" in text
    assert "All four scanner sources reported no findings" not in text
    run = json.loads(render_sarif(report, scan))["runs"][0]
    assert not run["invocations"][0]["executionSuccessful"]
    assert run["invocations"][0]["toolExecutionNotifications"][0]["level"] == "error"
    assert not run["results"]


def test_invalid_policy_clean_scans_still_block(policy, tmp_path):
    scan = combine_reports(reports("clean"))
    enriched = enrich_report(scan, inputs=ContextInputs(as_of=DAY))
    invalid = tmp_path / "policy.yml"
    invalid.write_text("malformed: ", encoding="utf-8")
    report = evaluate_policy_file(enriched, invalid)
    payload = json.loads(render_json(report))
    assert not payload["input_valid"] and payload["scan_is_clean"] and not payload["is_clean"]
    assert payload["decision"] == "BLOCK" and payload["reasons"][0]["code"] == "POLICY_INVALID"
    assert "Evaluation failed" in render_summary(report)


@pytest.mark.parametrize("code", ["INPUT_INVALID", "SCAN_EXECUTION_FAILED", "OUTPUT_FAILED"])
def test_invalid_cli_report_does_not_echo_exception(code):
    marker = "PRIVATE_CREDENTIAL_EXCEPTION"
    report = DecisionReport(
        Decision.BLOCK, (), None, None, False, False, (DecisionReason(code, marker),)
    )
    for renderer in RENDERERS:
        assert marker not in renderer(report)
    assert json.loads(render_json(report))["reasons"][0]["code"] == code


def test_report_rejects_unpaired_different_reports(positive, clean):
    report, _ = positive
    _, scan = clean
    for renderer in RENDERERS:
        with pytest.raises(ReportValidationError, match="invalid or inconsistent"):
            renderer(report, scan)


def test_report_rejects_same_scan_summary_with_changed_finding_identity(positive):
    report, scan = positive
    altered = replace(scan.findings[0], file_path="another.py")
    wrong_scan = replace(scan, findings=(altered, *scan.findings[1:]))
    with pytest.raises(ReportValidationError):
        render_json(report, wrong_scan)


@pytest.mark.parametrize("renderer", RENDERERS)
def test_forged_pass_is_rejected(positive, renderer):
    report, scan = positive
    forged = replace(report, decision=Decision.PASS)
    with pytest.raises(ReportValidationError):
        renderer(forged, scan)


def test_untrusted_free_text_not_exported_and_html_escapes_source_path(policy):
    batch = reports("clean")
    batch[0] = reports()[0]
    scan = combine_reports(batch)
    marker = "RAW_SOURCE_CREDENTIAL"
    # A hostile filename may contain angle brackets, spaces, question marks and
    # hashes on POSIX; it remains a plain text value, never executable markup.
    path = "folder/<img src=x onerror=alert(1)> ?# file.py"
    finding = replace(
        scan.findings[0],
        file_path=path,
        message=marker,
        line_number=2,
        column_number=3,
        metadata={},
    )
    scan = replace(scan, findings=(finding,))
    report = evaluate(scan, policy)
    for renderer in RENDERERS:
        assert marker not in renderer(report, scan)
    html = render_html(report, scan)
    assert path not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "Content-Security-Policy" in html

    class Tags(HTMLParser):
        def __init__(self):
            super().__init__()
            self.tags = []
            self.attrs = []

        def handle_starttag(self, tag, attrs):
            self.tags.append(tag)
            self.attrs.extend(attrs)

    parser = Tags()
    parser.feed(html)
    assert not {"script", "img", "iframe", "object", "a"} & set(parser.tags)
    assert not any(key.startswith("on") for key, _ in parser.attrs)
    summary = render_summary(report, scan)
    assert path not in summary and "alert(1)" not in summary
    sarif = json.loads(render_sarif(report, scan))
    physical = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == (
        "folder/%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E%20%3F%23%20file.py"
    )
    assert physical["region"] == {"startLine": 2, "startColumn": 3}


def test_sarif_retains_gate_decision_and_does_not_invent_coordinates(positive):
    report, scan = positive
    data = json.loads(render_sarif(report, scan))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "OpenSecGate"
    assert run["properties"]["gateDecision"] == report.decision.value
    assert run["invocations"][0]["executionSuccessful"]
    rules = run["tool"]["driver"]["rules"]
    levels = {"PASS": "note", "WARN": "warning", "BLOCK": "error"}
    assert len(run["results"]) == len(report.findings)
    for item, source, row in zip(run["results"], scan.findings, report.findings, strict=True):
        assert rules[item["ruleIndex"]]["id"] == item["ruleId"]
        assert item["properties"]["scannerSeverity"] == source.severity.value
        assert item["properties"]["gateDecision"] == row.decision.value
        assert item["level"] == levels[row.decision.value]
        assert item["properties"]["findingId"] == source.finding_id
        if source.file_path is None:
            assert "locations" not in item
        elif source.line_number is None:
            assert "region" not in item["locations"][0]["physicalLocation"]
    assert any(f.category == Category.SECRET for f in scan.findings)


def test_sarif_omits_entire_location_when_source_unknown(policy):
    batch = reports("clean")
    batch[0] = reports()[0]
    scan = combine_reports(batch)
    finding = replace(
        scan.findings[0], file_path=None, line_number=None, column_number=None, metadata={}
    )
    scan = replace(scan, findings=(finding,))
    report = evaluate(scan, policy)
    result = json.loads(render_sarif(report, scan))["runs"][0]["results"][0]
    assert "locations" not in result
    assert "Location unknown" in render_text(report, scan)


def test_source_rule_grammar_rejects_unsafe_direct_model(policy):
    batch = reports("clean")
    batch[0] = reports()[0]
    scan = combine_reports(batch)
    finding = replace(scan.findings[0], rule_id="<script>unsafe</script>")
    scan = replace(scan, findings=(finding,))
    report = evaluate(scan, policy)
    for renderer in RENDERERS:
        with pytest.raises(ReportValidationError, match="invalid or inconsistent") as caught:
            renderer(report, scan)
        assert "unsafe" not in str(caught.value)


def test_invisible_directional_characters_are_visible_in_human_reports(policy):
    batch = reports("clean")
    batch[0] = reports()[0]
    scan = combine_reports(batch)
    path = "folder/\u202ename.py"
    finding = replace(scan.findings[0], file_path=path)
    scan = replace(scan, findings=(finding,))
    report = evaluate(scan, policy)
    for renderer in (render_text, render_html):
        rendered = renderer(report, scan)
        assert "\u202e" not in rendered
        assert r"\u202e" in rendered
    assert json.loads(render_json(report, scan))["findings"][0]["source"]["file_path"] == path


def test_renderers_reject_forged_fixed_secret_override(policy):
    from opensecgate.secret_context import SecretLocationRules

    batch = reports("clean")
    batch[2] = reports()[2]
    scan = combine_reports(batch)
    report = evaluate_report(
        enrich_report(
            scan,
            inputs=ContextInputs(
                as_of=DAY, secret_rules=SecretLocationRules(application_paths=("example.txt",))
            ),
        ),
        policy,
    )
    assert report.decision == Decision.BLOCK
    row = report.findings[0]
    assert any(reason.code == "LIVE_SECRET_BLOCK" for reason in row.reasons)
    tampered = replace(
        report,
        decision=Decision.PASS,
        findings=(replace(row, decision=Decision.PASS),),
        reasons=(DecisionReason("FINDING_PASS", "Highest finding decision is PASS."),),
    )
    for renderer in RENDERERS:
        with pytest.raises(ReportValidationError):
            renderer(tampered, scan)
        with pytest.raises(ReportValidationError):
            renderer(tampered)


def test_paired_context_cannot_hide_applicable_uncertainty(positive):
    report, scan = positive
    i = next(i for i, row in enumerate(report.findings) if row.unknown_evidence)
    row = report.findings[i]
    tampered = replace(
        row,
        unknown_evidence=(),
        reasons=tuple(reason for reason in row.reasons if reason.code != "UNKNOWN_CONTEXT"),
    )
    rows = (*report.findings[:i], tampered, *report.findings[i + 1 :])
    with pytest.raises(ReportValidationError):
        render_json(replace(report, findings=rows), scan)


def test_report_rejects_conflicting_aggregate_reason(clean):
    report, scan = clean
    tampered = replace(
        report, reasons=(DecisionReason("FINDING_PASS", "Highest finding decision is PASS."),)
    )
    with pytest.raises(ReportValidationError):
        render_json(tampered, scan)
