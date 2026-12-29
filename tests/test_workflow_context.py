from datetime import date
from pathlib import Path

import pytest

from opensecgate.adapters.zizmor import read_zizmor_json
from opensecgate.context import build_finding_context
from opensecgate.decision import Decision, evaluate_report
from opensecgate.enrichment import EnrichedReport
from opensecgate.integration import CombinedReport, ScanSummary
from opensecgate.models import Category, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import load_policy
from opensecgate.workflow_context import (
    WorkflowContext,
    classify_workflow_privilege,
    inspect_workflow,
)

WORKFLOW = ".github/workflows/positive.yml"
FIXTURE = Path(__file__).parent / "fixtures/zizmor/positive.json"


def inspect(tmp_path, yaml_text):
    path = tmp_path / "workflow.yml"
    path.write_text(yaml_text)
    return inspect_workflow(path)


@pytest.mark.parametrize(
    "on", ["workflow_run", "[push, workflow_run]", "{workflow_run: {}, push: {}}"]
)
def test_literal_github_on_and_job_level_write(tmp_path, on):
    info = inspect(
        tmp_path,
        f"""
on: {on}
permissions: read-all
jobs:
  synthetic:
    permissions:
      contents: write
    steps:
      - run: echo synthetic
      - uses: example/action@v1
""",
    )
    assert (info.status, info.write_permissions, info.risky_triggers, info.unpinned_actions) == (
        "AVAILABLE",
        True,
        ("workflow_run",),
        True,
    )


@pytest.mark.parametrize(
    ("uses", "expected"),
    [
        ("example/action@" + "0123456789abcdef" * 2 + "01234567", False),
        ("example/action@v1", True),
        ("example/action", True),
        ("./local-action", False),
        ("docker://example/image@sha256:" + "a" * 64, False),
        ("docker://example/image:stable", True),
        ("${{ inputs.reference }}", None),
    ],
)
def test_action_and_reusable_workflow_pinning(tmp_path, uses, expected):
    info = inspect(
        tmp_path,
        f"""
on: push
permissions: {{}}
jobs:
  synthetic:
    uses: '{uses}'
""",
    )
    assert info.write_permissions is False
    assert info.risky_triggers == ()
    assert info.unpinned_actions is expected


def test_omitted_permissions_and_malformed_jobs_leave_uncertainty(tmp_path):
    info = inspect(
        tmp_path,
        """
on: [push, issue_comment]
jobs:
  no_permissions:
    steps:
      - run: echo synthetic
  malformed:
""",
    )
    assert info.status == "PARTIAL"
    assert info.write_permissions is None
    assert info.risky_triggers == ("issue_comment",)
    assert info.unpinned_actions is None


@pytest.mark.parametrize(
    "source",
    [
        "on: [unclosed",
        "on: push\non: workflow_dispatch",
        "on: &event push\ncopy: *event",
        "on: !!python/object:object {}",
    ],
)
def test_invalid_or_unsupported_yaml(tmp_path, source):
    assert inspect(tmp_path, source).status == "INVALID"


def test_unreadable_and_bounded_inputs(tmp_path):
    assert inspect_workflow(tmp_path / "missing.yml").status == "UNREADABLE"
    assert inspect(tmp_path, "#" * (256 * 1024 + 1)).status == "INVALID"


def test_replay_existing_zizmor_report_and_match_workflow_path(tmp_path):
    report = read_zizmor_json(FIXTURE, exit_code=14)
    path = tmp_path / "positive.yml"
    path.write_text("""
on: [push]
permissions: write-all
jobs:
  synthetic:
    steps:
      - uses: actions/checkout@v4
""")
    result = classify_workflow_privilege(report.findings, workflow_files={WORKFLOW: path})
    assert len(result) == 2
    assert [r.finding_id for r in result] == [f.finding_id for f in report.findings]
    assert all(r.privilege.write_permissions and r.privilege.unpinned_actions for r in result)
    assert result[0].to_dict()["risky_triggers"] == []
    unknown = classify_workflow_privilege(report.findings, workflow_files={})
    assert all(r.privilege.status == "MISSING_SOURCE" for r in unknown)


def test_non_workflow_locations_cannot_supply_context(tmp_path):
    action = Finding(
        scanner=Scanner.ZIZMOR,
        category=Category.WORKFLOW,
        rule_id="example",
        severity=Severity.LOW,
        message="Synthetic test.",
        file_path="action.yml",
    )
    (result,) = classify_workflow_privilege(
        [action], workflow_files={"action.yml": tmp_path / "file"}
    )
    assert result.privilege.status == "MISSING_SOURCE"


@pytest.mark.parametrize(
    "steps",
    ["[]", "[{name: synthetic}]", "[{run: []}]", "[{run: ''}]", "[{run: ' ', name: synthetic}]"],
)
def test_invalid_step_content_cannot_establish_no_unpinned_actions(tmp_path, steps):
    info = inspect(
        tmp_path,
        f"on: push\npermissions: read-all\njobs:\n  synthetic:\n    steps: {steps}\n",
    )
    assert info.status == "PARTIAL"
    assert info.write_permissions is False
    assert info.risky_triggers == ()
    assert info.unpinned_actions is None


def test_positive_action_reference_survives_other_malformed_step(tmp_path):
    info = inspect(
        tmp_path,
        """
on: [push]
permissions: read-all
jobs:
  synthetic:
    steps:
      - name: malformed
      - uses: example/action@v1
""",
    )
    assert info.unpinned_actions is True


def test_positive_risky_trigger_survives_incomplete_other_declaration(tmp_path):
    info = inspect(
        tmp_path,
        """
on: [pull_request_target, {}]
permissions: write-all
jobs:
  synthetic:
    steps:
      - uses: example/action@v1
""",
    )
    assert info.status == "PARTIAL"
    assert info.risky_triggers == ("pull_request_target",)
    assert info.write_permissions is True and info.unpinned_actions is True


def test_malformed_event_without_positive_stays_unknown(tmp_path):
    info = inspect(
        tmp_path,
        """
on: [push, {}]
permissions: read-all
jobs:
  synthetic:
    steps:
      - run: echo synthetic
""",
    )
    assert info.status == "PARTIAL"
    assert info.risky_triggers is None


@pytest.mark.parametrize(
    "source", ["data: " + "[" * 70 + "x" + "]" * 70, "data: [" + "x," * 33_000 + "]"]
)
def test_structural_yaml_limits_before_context_classification(tmp_path, source):
    assert len(source.encode()) < 256 * 1024
    assert inspect(tmp_path, source).status == "INVALID"


def test_run_only_valid_step_still_has_known_no_unpinned_actions(tmp_path):
    info = inspect(
        tmp_path,
        """
on: [push]
permissions: read-all
jobs:
  synthetic:
    steps:
      - run: echo synthetic
""",
    )
    assert info.status == "AVAILABLE"
    assert info.risky_triggers == ()
    assert info.write_permissions is False
    assert info.unpinned_actions is False


def test_current_repository_ci_workflow_is_not_rejected():
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
    assert inspect_workflow(workflow).status in ("AVAILABLE", "PARTIAL")


def test_directory_context_input_is_unreadable(tmp_path):
    assert inspect_workflow(tmp_path).status == "UNREADABLE"


@pytest.mark.parametrize(
    ("severity", "source", "expected", "score"),
    [
        (
            Severity.LOW,
            "on: push\npermissions: read-all\njobs:\n  synthetic:\n    steps: []\n",
            Decision.WARN,
            10,
        ),
        (
            Severity.MEDIUM,
            (
                "on: [pull_request_target, {}]\npermissions: write-all\n"
                "jobs:\n  synthetic:\n    steps:\n      - uses: example/action@v1\n"
            ),
            Decision.BLOCK,
            70,
        ),
    ],
)
def test_context_parser_regressions_reach_the_decision_engine(
    tmp_path, severity, source, expected, score
):
    finding = Finding(
        scanner=Scanner.ZIZMOR,
        category=Category.WORKFLOW,
        rule_id="synthetic",
        severity=severity,
        message="Synthetic test.",
        file_path=".github/workflows/synthetic.yml",
    )
    privilege = inspect(tmp_path, source)
    context = build_finding_context(
        finding, workflow_privilege=WorkflowContext(finding.finding_id, privilege)
    )
    exit_code = 12 if severity == Severity.LOW else 13
    scans = tuple(
        ScanSummary(
            scanner,
            "1.0.0",
            exit_code if scanner == finding.scanner else 0,
            ScanStatus.SUCCESS,
            None,
            (0,) if scanner == finding.scanner else (),
        )
        for scanner in Scanner
    )
    report = EnrichedReport(
        CombinedReport(scans, (finding,), ()), (context,), date(2026, 12, 23), None, None
    )
    policy = load_policy(Path(__file__).resolve().parents[1] / "policy.yml")
    result = evaluate_report(report, policy)
    assert result.input_valid and not result.is_clean
    assert result.decision == expected
    assert result.findings[0].score == score
