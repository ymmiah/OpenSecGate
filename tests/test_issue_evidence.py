"""Core evidence interpretation preserves unknowns and never trusts raw prose."""

import json

import pytest
from test_reporting import policy, positive  # noqa: F401

from opensecgate.issue_evidence import LocationPrecision, assess_issue
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.reporting import render_json, render_sarif, render_text
from opensecgate.runner import _valid_reported_lines


def _finding(**fields):
    base = {"scanner": Scanner.ZIZMOR, "category": Category.WORKFLOW,
            "rule_id": "unpinned-uses", "severity": Severity.HIGH, "message": "raw secret"}
    base.update(fields)
    return Finding(**base)


@pytest.mark.parametrize("fields,precision", [
    ({}, LocationPrecision.UNKNOWN),
    ({"file_path": "test.yml"}, LocationPrecision.FILE),
    ({"file_path": "test.yml", "line_number": 3}, LocationPrecision.LINE),
    ({"file_path": "test.yml", "line_number": 3, "metadata": {"end_line": 4}},
     LocationPrecision.RANGE),
])
def test_exact_location_precision(fields, precision):
    row = _finding(**fields)
    issue = assess_issue(row)
    assert issue.location_precision == precision
    assert issue.finding_id == row.finding_id
    assert issue.verification == "SCANNER_REPORTED_NOT_INDEPENDENTLY_VERIFIED"
    assert "raw secret" not in str(issue.to_dict())


def test_reviewed_rule_and_unknown_rule_never_guesses():
    issue = assess_issue(_finding())
    assert issue.interpretation == "DOCUMENTED_RULE" and "commit" in issue.mechanism
    other = assess_issue(_finding(rule_id="custom-unpinned-uses"))
    assert other.interpretation == "RULE_REVIEW_REQUIRED"
    assert "Unknown" in other.possible_impact


@pytest.mark.parametrize("data,start,end,expected", [
    (b"a\n", 1, 2, True),
    (b"a\n", 2, 2, False),
    (b"a\nb", 1, 3, False),
    (b"a\r\nb\r\n", 2, 3, True),
    (b"a", 1, 1, True),
    (b"", 1, 1, False),
])
def test_native_anchor_bounds(tmp_path, data, start, end, expected):
    (tmp_path / "test.yml").write_bytes(data)
    finding = _finding(file_path="test.yml", line_number=start, metadata={"end_line": end})
    assert _valid_reported_lines(finding, tmp_path, {}) is expected


def test_all_paired_outputs_preserve_core_evidence(positive):  # noqa: F811
    report, scan = positive
    payload = json.loads(render_json(report, scan))
    for row, finding in zip(payload["findings"], scan.findings, strict=True):
        assert row["issue_evidence"] == json.loads(json.dumps(assess_issue(finding).to_dict()))
    assert "Reported mechanism:" in render_text(report, scan)
    sarif = json.loads(render_sarif(report, scan))
    assert all("issueEvidence" in row["properties"] for row in sarif["runs"][0]["results"])
    assert all(row["issue_evidence"] is None
               for row in json.loads(render_json(report))["findings"])


def test_anchor_must_match_exact_finding_and_location(positive):  # noqa: F811
    from opensecgate.issue_evidence import AnchorState, NativeAnchor, validate_anchor
    from opensecgate.reporting import ReportValidationError

    report, scan = positive
    row = _finding(file_path="test.yml", line_number=3)
    validate_anchor(NativeAnchor(row.finding_id, AnchorState.MUTABLE_REF, 3), row)
    with pytest.raises(ValueError):
        validate_anchor(NativeAnchor(row.finding_id, AnchorState.MUTABLE_REF, 4), row)
    with pytest.raises(ReportValidationError):
        render_json(report, scan, anchors=(NativeAnchor(row.finding_id, AnchorState.LINE, 3),))


def test_workflow_anchor_does_not_confuse_script_or_comment_with_uses(tmp_path):
    from opensecgate.workflow_context import mutable_action_at_line

    path = tmp_path / "workflow.yml"
    path.write_text("on: push\njobs:\n  sample:\n    steps:\n"
                    "      - run: |\n          uses: actions/checkout@v4\n"
                    "      # uses: actions/checkout@v4\n"
                    "      - uses: actions/checkout@v4\n"
                    "      - uses: actions/checkout@" + "a" * 40 + "\n")
    assert not mutable_action_at_line(path, 6)
    assert not mutable_action_at_line(path, 7)
    assert mutable_action_at_line(path, 8)
    assert not mutable_action_at_line(path, 9)
