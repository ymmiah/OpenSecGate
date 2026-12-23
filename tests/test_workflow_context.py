from pathlib import Path

import pytest

from opensecgate.adapters.zizmor import read_zizmor_json
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.workflow_context import classify_workflow_privilege, inspect_workflow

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
