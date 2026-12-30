"""End-to-end safety tests using the saved scanners and synthetic context replay.

These fixtures predate Stage 4. They establish decision behaviour, not evaluation
benchmark quality. They never invoke scanners, a remote feed, or target code.
"""

import json
from collections import Counter
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest
from test_integration import COUNTS, changed, reports

from opensecgate.context import Evidence, EvidenceState
from opensecgate.decision import evaluate_policy_file, evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.exploitation_context import Snapshot
from opensecgate.integration import combine_reports
from opensecgate.models import Category, Diagnostic, ScanStatus, Severity
from opensecgate.policy import Policy, load_policy
from opensecgate.secret_context import SecretLocationRules

ROOT = Path(__file__).resolve().parents[1]
DAY = date(2026, 12, 23)


@pytest.fixture
def policy():
    return load_policy(ROOT / "policy.yml")


@pytest.fixture
def replay_inputs(monkeypatch, tmp_path):
    # Reuse the existing Stage 3.08 synthetic evidence construction.
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from check_context_enrichment import demo_inputs

    return demo_inputs(tmp_path, combine_reports(reports()))


@pytest.fixture
def positive(replay_inputs):
    return enrich_report(combine_reports(reports()), inputs=replay_inputs)


def _reason_codes(report):
    return {reason.code for reason in report.reasons}


def _assert_fail_closed(report, *, input_valid):
    assert report.decision == "BLOCK"
    assert report.input_valid is input_valid
    assert not report.is_clean
    assert report.reasons
    if not input_valid:
        assert not report.findings


def _finding_decision(report, finding, position):
    result = report.findings[position]
    assert result.position == position
    assert result.finding_id == finding.finding_id
    assert result.severity == finding.severity
    assert result.category == finding.category
    return result


def _scenario_result(enriched, policy):
    result = evaluate_report(enriched, policy)
    assert result.input_valid
    assert result.policy_digest == policy.digest
    assert result.scan_status == enriched.scan_report.status
    assert result.scan_is_clean == enriched.scan_report.is_clean
    assert result.scans == enriched.scan_report.scans
    for position, finding in enumerate(enriched.scan_report.findings):
        decision = _finding_decision(result, finding, position)
        assert decision.context == enriched.contexts[position]
        assert 0 <= decision.score <= 100
        assert decision.raw_score == decision.base_score + sum(
            contribution.points for contribution in decision.contributions
        )
        assert decision.reasons
    assert len(result.findings) == len(enriched.scan_report.findings)
    return result


def test_existing_four_scanner_fixture_replay_has_stable_scores(positive, policy, replay_inputs):
    result = _scenario_result(positive, policy)
    assert result.decision == "BLOCK"
    assert not result.is_clean
    assert Counter(row.decision for row in result.findings) == {"BLOCK": 4, "WARN": 9}
    # Independently calculated from the frozen fixture order and proposed policy.
    assert [row.raw_score for row in result.findings] == [
        40,
        85,
        60,
        60,
        90,
        85,
        60,
        55,
        55,
        60,
        40,
        60,
        90,
    ]
    assert result.to_dict() == evaluate_report(positive, policy).to_dict()
    reordered = enrich_report(combine_reports(reversed(reports())), inputs=replay_inputs)
    assert result.to_dict() == evaluate_report(reordered, policy).to_dict()
    wire = json.dumps(result.to_dict(), sort_keys=True, allow_nan=False)
    assert "OPENSECGATE_SYNTHETIC_MARKER" not in wire
    assert len(json.loads(wire)["findings"]) == 13


def test_degraded_context_preserves_valid_scan_and_independent_evidence(
    positive, policy, replay_inputs, tmp_path
):
    broken = tmp_path / "malformed-epss.csv"
    broken.write_text("invalid synthetic report\n", encoding="utf-8")
    degraded = enrich_report(
        positive.scan_report, inputs=replace(replay_inputs, epss_csv=broken, workflow_files={})
    )
    result = _scenario_result(degraded, policy)
    assert result.scan_status == ScanStatus.SUCCESS
    assert result.kev.status == "AVAILABLE"
    assert result.epss.status == "INVALID"
    assert Counter(row.decision for row in result.findings) == {"BLOCK": 4, "WARN": 9}
    assert [row.raw_score for row in result.findings] == [
        40,
        85,
        60,
        60,
        90,
        85,
        60,
        55,
        55,
        60,
        40,
        40,
        70,
    ]
    dependency = next(row for row in result.findings if row.category == Category.DEPENDENCY)
    assert dependency.context.exploitation.epss_state == EvidenceState.UNKNOWN
    assert dependency.context.exploitation.kev_listed.value is False


def test_clean_fixture_requires_all_four_scanners(policy):
    clean = enrich_report(combine_reports(reports("clean")), inputs=ContextInputs(as_of=DAY))
    result = _scenario_result(clean, policy)
    assert result.decision == "PASS"
    assert result.is_clean
    assert not result.findings
    assert result.kev is None and result.epss is None
    assert len(result.scans) == 4


@pytest.mark.parametrize(
    ("level", "expected"), [("note", "PASS"), ("warning", "WARN"), ("error", "BLOCK")]
)
def test_code_only_finding_exercises_each_gate_outcome_without_clean_claim(
    level, expected, policy, tmp_path
):
    batch = reports("clean")
    sarif = json.loads(reports()[0].path.read_text(encoding="utf-8"))
    sarif["runs"][0]["results"][0]["level"] = level
    batch[0] = changed(batch[0], tmp_path, sarif)
    scan = combine_reports(batch)
    result = _scenario_result(enrich_report(scan, inputs=ContextInputs(as_of=DAY)), policy)
    assert result.decision == expected
    assert result.findings[0].decision == expected
    assert result.scan_status == ScanStatus.SUCCESS
    assert not result.scan_is_clean and not result.is_clean
    assert not result.findings[0].unknown_evidence


def test_valid_policy_file_matches_in_memory_policy(positive, policy):
    assert (
        evaluate_policy_file(positive, ROOT / "policy.yml").to_dict()
        == evaluate_report(positive, policy).to_dict()
    )


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("label", ["clean", "positive"])
def test_each_omitted_scanner_is_fail_closed(index, label, policy):
    batch = reports(label)
    batch.pop(index)
    enriched = enrich_report(combine_reports(batch), inputs=ContextInputs(as_of=DAY))
    result = _scenario_result(enriched, policy)
    _assert_fail_closed(result, input_valid=True)
    assert result.scan_status == ScanStatus.PARTIAL
    assert "SCAN_INCOMPLETE" in _reason_codes(result)
    assert result.scans[index].diagnostic == Diagnostic.SCANNER_UNAVAILABLE
    assert len(result.findings) == (0 if label == "clean" else 13 - COUNTS[index])


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("failure", ["unreadable", "malformed", "execution"])
def test_genuine_scan_failures_remain_distinct(index, failure, policy, tmp_path):
    batch = reports()
    if failure == "execution":
        batch[index] = replace(batch[index], exit_code=-9)
        expected = Diagnostic.EXECUTION_FAILED
        count = 13
    else:
        path = tmp_path / "synthetic-report"
        if failure == "malformed":
            path.write_bytes(b"{")
        batch[index] = replace(batch[index], path=path)
        expected = (
            Diagnostic.REPORT_UNREADABLE if failure == "unreadable" else Diagnostic.REPORT_INVALID
        )
        count = 13 - COUNTS[index]
    enriched = enrich_report(combine_reports(batch), inputs=ContextInputs(as_of=DAY))
    result = _scenario_result(enriched, policy)
    _assert_fail_closed(result, input_valid=True)
    assert result.scans[index].diagnostic == expected
    assert len(result.findings) == count


def test_no_or_aliased_sources_cannot_be_clean(policy):
    empty = enrich_report(combine_reports([]), inputs=ContextInputs(as_of=DAY))
    result = _scenario_result(empty, policy)
    _assert_fail_closed(result, input_valid=True)
    assert result.scan_status == ScanStatus.FAILED

    batch = reports("clean")
    batch[3] = replace(batch[3], path=batch[2].path)
    aliased = enrich_report(combine_reports(batch), inputs=ContextInputs(as_of=DAY))
    result = _scenario_result(aliased, policy)
    _assert_fail_closed(result, input_valid=True)
    assert all(scan.diagnostic == Diagnostic.UNSUPPORTED_FORMAT for scan in result.scans[2:])


@pytest.mark.parametrize("index", range(4))
def test_repeated_scans_keep_provenance_without_double_scoring(index, policy, replay_inputs):
    batch = reports()
    scan = combine_reports([*batch, batch[index]])
    result = _scenario_result(enrich_report(scan, inputs=replay_inputs), policy)
    assert result.scan_status == ScanStatus.SUCCESS
    assert len(result.findings) == 13
    assert len(result.scans) == 5
    assert scan.duplicate_count == COUNTS[index]
    assert result.scans[index].finding_indexes == result.scans[index + 1].finding_indexes
    assert Counter(row.decision for row in result.findings) == {"BLOCK": 4, "WARN": 9}


@pytest.fixture
def conflicted(tmp_path, replay_inputs):
    batch = reports()
    sarif = json.loads(batch[0].path.read_text(encoding="utf-8"))
    item = sarif["runs"][0]["results"][0]
    sarif["runs"][0]["results"].extend([item, {**item, "level": "error"}])
    path = tmp_path / "conflict"
    path.mkdir()
    batch[0] = changed(batch[0], path, sarif)
    return enrich_report(combine_reports(batch), inputs=replay_inputs)


def test_conflicting_same_ids_never_overwrite_each_other(conflicted, policy):
    result = _scenario_result(conflicted, policy)
    _assert_fail_closed(result, input_valid=True)
    assert result.scan_status == ScanStatus.PARTIAL
    assert len(result.findings) == 14 and len(result.conflicting_ids) == 1
    cases = [row for row in result.findings if row.finding_id in result.conflicting_ids]
    assert len(cases) == 2
    assert {row.severity for row in cases} == {Severity.HIGH, Severity.MEDIUM}
    assert {row.decision for row in cases} == {"BLOCK", "WARN"}
    assert cases[0].position != cases[1].position


def test_unreported_identity_conflict_is_invalid(conflicted, policy):
    forged = replace(conflicted, scan_report=replace(conflicted.scan_report, conflicting_ids=()))
    result = evaluate_report(forged, policy)
    _assert_fail_closed(result, input_valid=False)


def _low_risk_policy(policy):
    # A deliberately permissive but valid configuration must not bypass fixed guards.
    data = policy.to_dict()
    data["severity"] = dict.fromkeys(data["severity"], 0)
    data["severity"]["UNKNOWN"] = 1
    data["thresholds"] = {"warn": 1, "block": 100}
    data["context_weights"] = dict.fromkeys(data["context_weights"], 0)
    return Policy(**data)


def test_kev_override_independent_of_epss_failure_and_numeric_policy(
    positive, policy, replay_inputs, tmp_path
):
    cve = "CVE-2024-47081"
    kev = tmp_path / "listed.json"
    kev.write_text(
        json.dumps(
            {
                "catalogVersion": "synthetic",
                "dateReleased": "2026-12-22",
                "count": 1,
                "vulnerabilities": [{"cveID": cve}],
            }
        ),
        encoding="utf-8",
    )
    malformed_epss = tmp_path / "bad.csv"
    malformed_epss.write_text("invalid\n", encoding="utf-8")
    enriched = enrich_report(
        positive.scan_report, inputs=replace(replay_inputs, kev_json=kev, epss_csv=malformed_epss)
    )
    result = _scenario_result(enriched, _low_risk_policy(policy))
    expected = [
        index
        for index, finding in enumerate(enriched.scan_report.findings)
        if cve in (*finding.vulnerability_ids, finding.rule_id)
    ]
    assert expected
    assert result.epss.status == "INVALID"
    assert result.kev.status == "AVAILABLE"
    assert [row.position for row in result.findings if row.decision == "BLOCK"] == expected
    assert all(
        result.findings[index].context.exploitation.kev_listed.value is True for index in expected
    )
    assert all(result.findings[index].score < 100 for index in expected)
    assert result.decision == "BLOCK"


def test_application_secret_overrides_all_scores_and_fixture_rule(positive, policy, replay_inputs):
    # The location rule is deliberately overlapped; application must win.
    rules = SecretLocationRules(application_paths=("example.txt",), fixture_files=("example.txt",))
    enriched = enrich_report(
        positive.scan_report, inputs=replace(replay_inputs, secret_rules=rules)
    )
    result = _scenario_result(enriched, _low_risk_policy(policy))
    blocked = [row for row in result.findings if row.decision == "BLOCK"]
    assert len(blocked) == 1
    assert blocked[0].category == Category.SECRET
    assert blocked[0].context.secret_location.value == "APPLICATION"
    assert blocked[0].score < 100
    assert result.decision == "BLOCK"


def test_observed_false_empty_and_zero_are_distinct_from_missing(
    positive, policy, replay_inputs, tmp_path
):
    source = tmp_path / "no-static-import.py"
    source.write_text("pass\n", encoding="utf-8")
    workflow = tmp_path / "read-only.yml"
    workflow.write_text(
        "on: push\npermissions: read-all\njobs:\n  test:\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - run: echo synthetic\n",
        encoding="utf-8",
    )
    inputs = replace(
        replay_inputs,
        source_groups={("PyPI", "requirements.txt"): {"app.py": source}},
        workflow_files={".github/workflows/positive.yml": workflow},
    )
    enriched = enrich_report(positive.scan_report, inputs=inputs)
    result = _scenario_result(enriched, policy)
    for row, finding in zip(result.findings, enriched.scan_report.findings, strict=True):
        if finding.package_name == "requests":
            assert row.context.source_import.state == EvidenceState.KNOWN
            assert row.context.source_import.value is False
            assert row.context.exploitation.kev_listed.value is False
            assert all(
                cve.epss_probability.state == EvidenceState.KNOWN
                and cve.epss_probability.value == 0
                for cve in row.context.exploitation.cves
            )
            assert row.raw_score == row.base_score + 15
        if row.category == Category.WORKFLOW:
            context = row.context.workflow_privilege
            assert context.write_permissions.state == EvidenceState.KNOWN
            assert context.write_permissions.value is False
            assert context.unpinned_actions.value is False
            assert context.risky_triggers.state == EvidenceState.KNOWN
            assert context.risky_triggers.value == ()
            assert row.raw_score == row.base_score
        if row.category == Category.SECRET:
            assert row.context.secret_location.value == "FIXTURE"
            assert row.decision == "WARN"


def test_confirmed_development_only_discount_not_granted_for_missing_lockfile(
    positive, policy, replay_inputs, tmp_path
):
    original = replay_inputs.npm_lockfiles["package-lock.json"]
    lockfile = json.loads(original.read_text(encoding="utf-8"))
    root = lockfile["packages"][""]
    root["devDependencies"] = root.pop("dependencies")
    lockfile["packages"]["node_modules/lodash"]["dev"] = True
    development = tmp_path / "development-lock.json"
    development.write_text(json.dumps(lockfile), encoding="utf-8")
    inputs = replace(replay_inputs, npm_lockfiles={"package-lock.json": development})
    proven = _scenario_result(enrich_report(positive.scan_report, inputs=inputs), policy)
    missing = _scenario_result(
        enrich_report(positive.scan_report, inputs=replace(inputs, npm_lockfiles={})), policy
    )
    for finding, with_dev, without_dev in zip(
        positive.scan_report.findings, proven.findings, missing.findings, strict=True
    ):
        if finding.package_name == "lodash":
            assert with_dev.context.dependency_scope.value == "DEVELOPMENT"
            assert with_dev.raw_score == with_dev.base_score + 5 - 10
            assert without_dev.context.dependency_scope.state == EvidenceState.UNKNOWN
            assert without_dev.raw_score == without_dev.base_score
            assert with_dev.decision != "PASS"
            assert without_dev.decision != "PASS"


def test_invalid_context_reason_is_not_copied_into_decision_output(positive, policy):
    position = next(
        i
        for i, finding in enumerate(positive.scan_report.findings)
        if finding.category == Category.DEPENDENCY
    )
    marker = "SYNTHETIC_UNTRUSTED_REASON_MARKER"
    contexts = positive.contexts
    original = contexts[position]
    altered = replace(original, dependency_role=replace(original.dependency_role, reason=marker))
    bad = replace(positive, contexts=(*contexts[:position], altered, *contexts[position + 1 :]))
    result = evaluate_report(bad, policy)
    _assert_fail_closed(result, input_valid=False)
    assert marker not in json.dumps(result.to_dict(), allow_nan=False)


def _bad_summary(report, index, **overrides):
    scans = report.scan_report.scans
    changed = replace(scans[index], **overrides)
    return replace(
        report,
        scan_report=replace(
            report.scan_report, scans=(*scans[:index], changed, *scans[index + 1 :])
        ),
    )


@pytest.mark.parametrize(
    "bad",
    [
        "missing_context",
        "extra_context",
        "wrong_order",
        "index_bool",
        "index_negative",
        "index_outside",
        "index_wrong_scanner",
        "orphan_finding",
        "success_diagnostic",
        "unsupported_success_exit",
        "bool_exit",
        "missing_version",
        "wrong_category",
        "truthy_string",
        "epss_nan",
        "epss_bool",
        "epss_outside",
        "kev_contradiction",
        "future_kev_snapshot",
    ],
)
def test_malformed_programmatic_boundary_not_a_clean_pass(bad, positive, policy):
    contexts = positive.contexts
    dep = next(
        index
        for index, finding in enumerate(positive.scan_report.findings)
        if finding.category == Category.DEPENDENCY
    )
    original = contexts[dep]

    if bad == "missing_context":
        modified = replace(positive, contexts=contexts[:-1])
    elif bad == "extra_context":
        modified = replace(positive, contexts=(*contexts, contexts[0]))
    elif bad == "wrong_order":
        modified = replace(positive, contexts=(contexts[1], contexts[0], *contexts[2:]))
    elif bad.startswith("index_"):
        indexes = {
            "index_bool": (True,),
            "index_negative": (-1,),
            "index_outside": (len(contexts),),
            "index_wrong_scanner": (dep,),
        }[bad]
        modified = _bad_summary(positive, 0, finding_indexes=indexes)
    elif bad == "orphan_finding":
        modified = _bad_summary(positive, 0, finding_indexes=())
    elif bad == "success_diagnostic":
        modified = _bad_summary(positive, 0, diagnostic=Diagnostic.EXECUTION_FAILED)
    elif bad == "unsupported_success_exit":
        modified = _bad_summary(positive, 0, exit_code=-9)
    elif bad == "bool_exit":
        modified = _bad_summary(positive, 0, exit_code=False)
    elif bad == "missing_version":
        modified = _bad_summary(positive, 0, version=None)
    elif bad == "wrong_category":
        code = replace(
            contexts[0],
            dependency_role=Evidence(EvidenceState.KNOWN, "DIRECT", "NPM_ROOT_DECLARATION"),
        )
        modified = replace(positive, contexts=(code, *contexts[1:]))
    elif bad == "truthy_string":
        ctx = replace(
            original, source_import=Evidence(EvidenceState.KNOWN, "false", "STATIC_IMPORT_FOUND")
        )
        modified = replace(positive, contexts=(*contexts[:dep], ctx, *contexts[dep + 1 :]))
    elif bad.startswith("epss_"):
        value = {"epss_nan": float("nan"), "epss_bool": True, "epss_outside": 1.01}[bad]
        cves = original.exploitation.cves
        assert cves
        row = replace(
            cves[0], epss_probability=Evidence(EvidenceState.KNOWN, value, "EPSS_PROBABILITY")
        )
        ctx = replace(original, exploitation=replace(original.exploitation, cves=(row, *cves[1:])))
        modified = replace(positive, contexts=(*contexts[:dep], ctx, *contexts[dep + 1 :]))
    elif bad == "kev_contradiction":
        ctx = replace(
            original,
            exploitation=replace(
                original.exploitation,
                kev_listed=Evidence(EvidenceState.KNOWN, True, "KEV_MEMBERSHIP"),
            ),
        )
        modified = replace(positive, contexts=(*contexts[:dep], ctx, *contexts[dep + 1 :]))
    else:
        modified = replace(positive, kev=Snapshot("AVAILABLE", "2026-12-24", "synthetic"))

    result = evaluate_report(modified, policy)
    _assert_fail_closed(result, input_valid=False)


@pytest.mark.parametrize("payload", [None, b"", b"thresholds: [70, 40]", b"\xff", b"a: &a [*a]"])
def test_invalid_policy_file_fails_closed_even_with_clean_scans(payload, tmp_path):
    path = tmp_path / "policy.yml"
    if payload is not None:
        path.write_bytes(payload)
    enriched = enrich_report(combine_reports(reports("clean")), inputs=ContextInputs(as_of=DAY))
    result = evaluate_policy_file(enriched, path)
    _assert_fail_closed(result, input_valid=False)
    assert result.policy_digest is None
    assert str(tmp_path) not in json.dumps(result.to_dict(), allow_nan=False)


def test_html_main_explains_context_and_safety_rules(positive, policy):
    from opensecgate.reporting import render_html, render_json

    result = evaluate_report(positive, policy)
    report = positive.scan_report
    before = render_json(result, report)
    main = render_html(result, report).split('<details class="audit">', 1)[0]
    for finding in result.findings:
        assert f"Why {finding.decision.value}?" in main
        assert f"Score {finding.score}/100" in main
    for finding in result.findings:
        codes = {reason.code for reason in finding.reasons}
        if "KEV_BLOCK" in codes:
            assert "Known exploitation in the KEV catalogue requires BLOCK." in main
        if "LIVE_SECRET_BLOCK" in codes:
            assert "A secret reported in an application path requires BLOCK." in main
    assert before == render_json(result, report)

