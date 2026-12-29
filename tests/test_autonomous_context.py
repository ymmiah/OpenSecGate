"""Evidence cache and scope isolation tests with synthetic, never live intelligence."""

import hashlib
import json
from datetime import date
from types import SimpleNamespace

from opensecgate.context import EvidenceState
from opensecgate.context_cache import load_context_cache
from opensecgate.context_metrics import context_coverage
from opensecgate.enrichment import ContextInputs
from opensecgate.exploitation_context import enrich_exploitation
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.runner import _snapshot_context
from opensecgate.workflow_context import classify_workflow_privilege

DAY = date(2026, 12, 29)
CVE = "CVE-2099-0001"
OTHER = "CVE-2099-0002"


def _finding(rule):
    return Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY, rule_id=rule,
                   severity=Severity.MEDIUM, message="Synthetic test evidence.")


def _cache(tmp_path, day="2026-12-28"):
    directory = tmp_path / "cache"
    directory.mkdir()
    payloads = {
        "kev": ("kev.json", json.dumps({"catalogVersion": day,
                                       "dateReleased": day, "count": 1,
                                       "vulnerabilities": [{"cveID": CVE}]}).encode()),
        "epss": ("epss.csv.gz", (f"#model_version:test,score_date:{day}\n"
                               f"cve,epss,percentile\n{CVE},0.5,0.8\n").encode()),
    }
    feeds = {}
    for key, (name, payload) in payloads.items():
        (directory / name).write_bytes(payload)
        feeds[key] = {"sha256": hashlib.sha256(payload).hexdigest()}
    (directory / "manifest.json").write_text(json.dumps({"schema_version": 1, "feeds": feeds}))
    staging = tmp_path / "staging"
    staging.mkdir()
    return directory, staging


def _intel(inputs):
    return enrich_exploitation(
        [_finding(CVE), _finding(OTHER)], as_of=inputs.as_of,
        kev_json=inputs.kev_json, epss_csv=inputs.epss_csv,
        kev_max_age_days=inputs.kev_max_age_days, epss_max_age_days=inputs.epss_max_age_days,
    )


def test_cache_automatically_joins_fresh_feeds_and_isolates_staged_copy(tmp_path):
    directory, staging = _cache(tmp_path)
    inputs, record = load_context_cache(ContextInputs(as_of=DAY), directory, staging)
    assert all(row["state"] == "HASH_VERIFIED" for row in record.values())
    (directory / "kev.json").write_text("changed after verified copy")
    report = _intel(inputs)
    assert report.kev.status == report.epss.status == "AVAILABLE"
    assert report.findings[0].kev_listed is True
    assert report.findings[0].cves[0].epss == 0.5
    assert report.findings[1].kev_listed is False


def test_cache_tamper_does_not_remove_independent_verified_feed(tmp_path):
    directory, staging = _cache(tmp_path)
    (directory / "kev.json").write_text("tampered")
    inputs, record = load_context_cache(ContextInputs(as_of=DAY), directory, staging)
    assert record["kev"]["state"] == "DIGEST_MISMATCH"
    assert record["epss"]["state"] == "HASH_VERIFIED"
    report = _intel(inputs)
    assert report.findings[0].kev_listed is None
    assert report.findings[0].cves[0].epss == 0.5


def test_stale_positive_kev_is_not_erased_but_absence_and_epss_are_unknown(tmp_path):
    directory, staging = _cache(tmp_path, "2026-12-01")
    inputs, _ = load_context_cache(ContextInputs(as_of=DAY), directory, staging)
    report = _intel(inputs)
    assert report.kev.status == report.epss.status == "STALE"
    assert report.findings[0].kev_listed is True
    assert report.findings[1].kev_listed is None
    assert report.findings[0].cves[0].epss is None


def test_future_cache_does_not_backdate_intelligence(tmp_path):
    directory, staging = _cache(tmp_path, "2026-12-30")
    inputs, _ = load_context_cache(ContextInputs(as_of=DAY), directory, staging)
    report = _intel(inputs)
    assert report.kev.status == report.epss.status == "FUTURE"
    assert all(row.kev_listed is None for row in report.findings)


def test_explicit_historical_context_is_not_overridden(tmp_path):
    directory, staging = _cache(tmp_path)
    explicit = tmp_path / "explicit.json"
    inputs, record = load_context_cache(
        ContextInputs(as_of=DAY, kev_json=explicit), directory, staging
    )
    assert inputs.kev_json == explicit and inputs.kev_max_age_days is None
    assert record["kev"]["state"] == "EXPLICIT_CONTEXT"


def test_missing_cache_does_not_guess(tmp_path):
    inputs, state = load_context_cache(ContextInputs(as_of=DAY), tmp_path / "missing", tmp_path)
    assert inputs.kev_json is None and inputs.epss_csv is None
    assert all(record["state"] == "MISSING" for record in state.values())


def test_nested_source_groups_do_not_cross_sibling_or_nested_project(tmp_path):
    snapshot = SimpleNamespace(
        workflows=(),
        lockfiles=("requirements.txt", "services/a/requirements.txt", "services/b/requirements.txt"),
        code=("main.py", "services/a/a.py", "services/b/b.py", "services/b/sub/c.py"),
    )
    inputs, counts = _snapshot_context(ContextInputs(as_of=DAY), tmp_path, snapshot)
    assert counts == (0, 0, 3)
    groups = inputs.source_groups
    assert set(groups["PyPI", "requirements.txt"]) == {"main.py"}
    assert set(groups["PyPI", "services/a/requirements.txt"]) == {"services/a/a.py"}
    assert set(groups["PyPI", "services/b/requirements.txt"]) == {
        "services/b/b.py", "services/b/sub/c.py"
    }


def test_job_scoping_does_not_transfer_write_permission_or_mutable_action(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text("on: push\npermissions: read-all\njobs:\n"
                    "  high:\n    permissions: write-all\n    steps:\n"
                    "      - uses: example/action@v1\n"
                    "  low:\n    steps:\n      - run: echo synthetic\n")
    label = ".github/workflows/sample.yml"

    def finding(line):
        return Finding(scanner=Scanner.ZIZMOR, category=Category.WORKFLOW,
                       rule_id="example", severity=Severity.MEDIUM, message="Synthetic",
                       file_path=label, line_number=line)

    high, low = classify_workflow_privilege(
        [finding(7), finding(10)], workflow_files={label: path}, scoped=True
    )
    assert (high.privilege.write_permissions, high.privilege.unpinned_actions) == (True, True)
    assert (low.privilege.write_permissions, low.privilege.unpinned_actions) == (False, False)
    assert high.privilege.job_start_line == 4 and low.privilege.job_start_line == 8
    replay = classify_workflow_privilege([finding(10)], workflow_files={label: path})
    assert replay[0].privilege.write_permissions is True
    assert replay[0].privilege.job_start_line is None


def test_context_completeness_distinguishes_partial_and_not_applicable(tmp_path):
    from opensecgate.context import build_finding_context
    from opensecgate.workflow_context import WorkflowContext, WorkflowPrivilege

    finding = Finding(scanner=Scanner.ZIZMOR, category=Category.WORKFLOW, rule_id="example",
                      severity=Severity.MEDIUM, message="Synthetic")
    context = build_finding_context(finding, workflow_privilege=WorkflowContext(
        finding.finding_id, WorkflowPrivilege("PARTIAL", None, (), True)
    ))
    assert context.workflow_privilege.write_permissions.state == EvidenceState.UNKNOWN
    result = context_coverage([context])
    assert result["workflow_privilege"]["PARTIAL"] == 1
    assert result["dependency_scope"]["NOT_APPLICABLE"] == 1
