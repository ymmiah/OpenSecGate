"""Strict native workflow scope and declaration observations."""
import json
from dataclasses import replace

import pytest

from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.workflow_location import validate_workflow_location, workflow_location

LABEL = ".github/workflows/fixture.yml"
SOURCE = """on: push
permissions: write-all
jobs:
  read_only_job:
    permissions: {contents: read}
    steps:
      - name: Review
        uses: owner/action@v1
        with:
          test: inert
      - run: echo inert
  writable_job:
    permissions: {issues: write, contents: write}
    steps:
      - uses: owner/other@v2
"""


def finding(source, marker, *, rule="unpinned-uses", last=None):
    lines = source.splitlines()
    first = next(i for i, line in enumerate(lines) if marker in line)
    end = first if last is None else next(i for i, line in enumerate(lines) if last in line)
    start_col = len(lines[first].split(marker, 1)[0].encode()) + 1
    tail = marker if last is None else last
    end_col = len((lines[end].split(tail, 1)[0] + tail).encode()) + 1
    return Finding(scanner=Scanner.ZIZMOR, category=Category.WORKFLOW,
                   rule_id=rule, severity=Severity.HIGH, message="Synthetic",
                   file_path=LABEL, line_number=first + 1, column_number=start_col,
                   metadata={"end_line": end+1, "end_column": end_col})


def inspect(tmp_path, source, mark, **kwargs):
    path = tmp_path / "workflow.yml"
    path.write_bytes(source.encode("utf-8"))
    target = finding(source, mark, **kwargs)
    fact = workflow_location(path, target)
    if fact is not None:
        validate_workflow_location(fact, target)
    return fact


def test_exact_step_and_job_override_do_not_mix_jobs(tmp_path):
    read = inspect(tmp_path, SOURCE, "owner/action@v1")
    write = inspect(tmp_path, SOURCE, "owner/other@v2")
    assert read.scope == "STEP" and read.job_line == 4 and read.step_index == 1
    assert (read.step_line, read.uses_line, read.uses_column) == (7, 8, 9)
    assert (read.permission_source, read.permission_line, read.permission_mode,
            read.write_scopes) == ("JOB", 5, "EXPLICIT", ())
    assert read.reference_association == "DIRECT" and read.pin_state == "MUTABLE"
    assert write.job_line == 12 and write.step_index == 1
    assert write.permission_mode == "EXPLICIT"
    assert write.write_scopes == ("contents", "issues")
    assert write.uses_line == 15 and write.reference_kind == "STEP_ACTION"


def test_other_finding_inside_action_step_is_not_direct_uses_match(tmp_path):
    fact = inspect(tmp_path, SOURCE, "test: inert", rule="artipacked")
    assert fact.scope == "STEP" and fact.uses_line == 8
    assert fact.reference_association == "ENCLOSING_STEP"


def test_run_step_does_not_inherit_neighbouring_action(tmp_path):
    fact = inspect(tmp_path, SOURCE, "run: echo inert", rule="template-injection")
    assert fact.step_index == 2 and fact.reference_kind == "NONE"


def test_root_finding_not_attributed_to_any_job(tmp_path):
    fact = inspect(tmp_path, SOURCE, "permissions: write-all", rule="excessive-permissions")
    assert fact.scope == "WORKFLOW" and fact.job_line is None
    assert fact.permission_source == "WORKFLOW" and fact.permission_mode == "WRITE_ALL"


def test_cross_job_and_trailing_comment_never_claim_exact_scope(tmp_path):
    assert inspect(tmp_path, SOURCE, "owner/action@v1", last="owner/other@v2") is None
    source = SOURCE.replace("  writable_job:", "# synthetic trailing comment\n  writable_job:")
    assert inspect(tmp_path, source, "# synthetic trailing comment") is None


@pytest.mark.parametrize("root,expected", [
    ("permissions: {contents: write, id-token: write}\n", ("EXPLICIT", ("contents", "id-token"))),
    ("permissions: {}\n", ("EXPLICIT", ())),
    ("permissions: read-all\n", ("READ_ALL", ())),
    ("permissions: write-all\n", ("WRITE_ALL", ())),
    ("permissions: {invalid_scope: write}\n", ("UNKNOWN", ())),
    ("permissions: {id-token: read}\n", ("UNKNOWN", ())),
    ("permissions: {models: write}\n", ("UNKNOWN", ())),
    ("", ("UNKNOWN", ())),
])
def test_declared_permissions_and_unknown_defaults(tmp_path, root, expected):
    src = f"on: push\n{root}jobs:\n  a:\n    steps:\n      - uses: owner/action@v1\n"
    fact = inspect(tmp_path, src, "owner/action@v1")
    assert (fact.permission_mode, fact.write_scopes) == expected
    if root:
        assert fact.permission_source == "WORKFLOW" and fact.permission_line == 2
    else:
        assert fact.permission_source == "UNDECLARED" and fact.permission_line is None


@pytest.mark.parametrize("reference,kind,state", [
    ("owner/action@v1", "STEP_ACTION", "MUTABLE"),
    ("owner/action@" + "a" * 40, "STEP_ACTION", "COMMIT_SHA"),
    ("./action", "STEP_ACTION", "LOCAL"),
    ("./../action", "STEP_ACTION", "UNKNOWN"),
    ("docker://example/image:latest", "STEP_ACTION", "MUTABLE"),
    ("docker://example/image@sha256:" + "a" * 64, "STEP_ACTION", "DIGEST"),
    ("owner/workflow/.github/workflows/check.yml@main", "REUSABLE_WORKFLOW", "MUTABLE"),
    ("owner/workflow/.github/workflows/check.yml@" + "a" * 40, "REUSABLE_WORKFLOW", "COMMIT_SHA"),
    ("./.github/workflows/check.yml", "REUSABLE_WORKFLOW", "LOCAL"),
    ("owner/action@v1", "REUSABLE_WORKFLOW", "UNKNOWN"),
    ("$" + "{{ inputs.reference }}", "STEP_ACTION", "UNKNOWN"),
])
def test_reference_shape_and_pin_evidence(tmp_path, reference, kind, state):
    call = ("    steps:\n      - uses: " if kind == "STEP_ACTION" else "    uses: ")
    source = "on: push\njobs:\n  caller:\n" + call + "'" + reference + "'\n"
    fact = inspect(tmp_path, source, reference)
    assert fact.reference_kind == kind and fact.pin_state == state
    assert fact.reference_association == "DIRECT"
    assert (fact.step_index is not None) == (kind == "STEP_ACTION")


def test_invalid_yaml_or_unsupported_coordinate_not_guessed(tmp_path):
    source = "on: push\njobs:\n  a:\n    steps:\n      - uses: owner/action@v1\n"
    file = tmp_path / "flow.yml"
    target = finding(source, "owner/action@v1")
    for invalid in (source.replace("on: push", "on: push\non: push"),
                    source.replace("on: push", "on: &x push\nalias: *x"),
                    "\ufeff" + source):
        file.write_bytes(invalid.encode())
        assert workflow_location(file, target) is None
    file.write_bytes(source.encode())
    assert workflow_location(file, replace(target, column_number=None)) is None
    assert workflow_location(file, replace(target, metadata={})) is None
    far = replace(target, metadata={"end_line": 99, "end_column": 1})
    assert workflow_location(file, far) is None


def test_flow_syntax_and_utf8_byte_column_disambiguate_same_line(tmp_path):
    source = ('on: push\njobs: {a: {steps: [{name: "café", uses: owner/action@v1}]}, '
              'b: {steps: [{uses: owner/other@v1}]}}\n')
    fact = inspect(tmp_path, source, "owner/action@v1")
    assert fact.job_line == 2 and fact.scope == "STEP" and fact.step_index == 1
    assert fact.uses_column == len(source.splitlines()[1].split("uses: ", 1)[0].encode()) + 1
    assert fact.reference_association == "DIRECT"


def test_malformed_mixed_job_and_step_calls_cannot_establish_reference(tmp_path):
    source = ("on: push\njobs:\n  a:\n    uses: owner/action@v1\n"
              "    steps:\n      - run: echo inert\n")
    fact = inspect(tmp_path, source, "owner/action@v1")
    assert fact.scope == "JOB" and fact.reference_kind == "NONE"
    mixed = "on: push\njobs:\n  a:\n    steps:\n      - uses: owner/action@v1\n        run: echo inert\n"
    assert inspect(tmp_path, mixed, "owner/action@v1").reference_kind == "NONE"


def test_no_raw_project_strings_are_exported_and_malformed_structure_rejected(tmp_path):
    source = SOURCE.replace("owner/action@v1", "private-inert-project/private-inert-name@private-ref")
    file = tmp_path / "flow.yml"
    file.write_text(source)
    target = finding(source, "private-ref")
    fact = workflow_location(file, target)
    serial = json.dumps(fact.to_dict())
    assert "private" not in serial and "read_only_job" not in serial and "Review" not in serial
    bad = [
        replace(fact, finding_id="wrong"),
        replace(fact, scope="JOB"),
        replace(fact, job_line=90),
        replace(fact, permission_mode="UNKNOWN", write_scopes=("contents",)),
        replace(fact, write_scopes=("not_real",)),
        replace(fact, reference_association="NONE"),
        replace(fact, uses_line=90),
    ]
    for value in bad:
        with pytest.raises(ValueError):
            validate_workflow_location(value, target)


def test_cached_locator_parses_same_snapshot_once(tmp_path, monkeypatch):
    from opensecgate import workflow_location as module

    path = tmp_path / "flow.yml"
    path.write_text(SOURCE, encoding="utf-8")
    locator = module.read_workflow_locator(path)
    assert locator is not None

    def prohibited(*args, **kwargs):
        raise AssertionError("the unchanged snapshot must not be read again")

    monkeypatch.setattr(module, "read_bounded_bytes", prohibited)
    assert locator.locate(finding(SOURCE, "owner/action@v1")).job_line == 4
    assert locator.locate(finding(SOURCE, "owner/other@v2")).job_line == 12
