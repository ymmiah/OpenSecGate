"""Redacted source observations; all test material is synthetic or public."""

import hashlib
import json
from dataclasses import replace
from datetime import date
from pathlib import Path

import pytest

from opensecgate.adapters.gitleaks import read_gitleaks_json
from opensecgate.decision import Decision, evaluate_report
from opensecgate.enrichment import ContextInputs, enrich_report
from opensecgate.integration import CombinedReport, ScanSummary
from opensecgate.models import Category, Finding, Scanner, ScanStatus, Severity
from opensecgate.policy import load_policy
from opensecgate.secret_context import SecretLocationRules
from opensecgate.secret_source_evidence import (
    SecretSourceFact,
    SecretSourceReference,
    observe_secret_source,
    validate_secret_source,
)
from opensecgate.secret_source_evidence import SecretSourceState as State

ROOT = Path(__file__).parent.parent
FIXTURE = ROOT / "tests/fixtures/gitleaks/positive.json"
# Values are public AWS IAM documentation examples (not supplied credentials).
PUBLIC = b"AKIAIOSFODNN7EXAMPLE"
PUBLIC_SECOND = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
MARKER = b"OPENSECGATE_SYNTHETIC_MARKER"
CONFIG = (
    b'title = "OpenSecGate synthetic fixture"\n[[rules]]\n'
    b'id = "opensecgate-synthetic-marker"\n'
    b'description = "A controlled scanner marker"\n'
    b'regex = "OPENSECGATE_SYNTHETIC_MARKER"\n'
)
UNKNOWN = b"fictional-candidate-value-for-test-only"


def finding(value=UNKNOWN, *, start=1, line=1, path="app.py", rule="generic-api-key", end=None):
    if end is None:
        end = start + len(value) - 1
    return Finding(
        scanner=Scanner.GITLEAKS,
        category=Category.SECRET,
        rule_id=rule,
        severity=Severity.UNKNOWN,
        message="Potential secret detected.",
        file_path=path,
        line_number=line,
        column_number=start,
        metadata={"end_line": line, "end_column": end},
    )


@pytest.mark.parametrize("value", [PUBLIC, PUBLIC_SECOND])
def test_exact_known_public_example(value):
    item = finding(value, start=6)
    fact = observe_secret_source(item, b'key="' + value + b'"\r\n')
    assert fact.state == State.PUBLIC_EXAMPLE
    assert fact.reference == SecretSourceReference.AWS_IAM
    output = json.dumps(fact.to_dict()).encode()
    assert value not in output
    assert hashlib.sha256(value).hexdigest().encode() not in output
    assert set(fact.to_dict()) == {"finding_id", "state", "reference"}


@pytest.mark.parametrize(
    "prefix,suffix",
    [(b"Z", b""), (b"", b"ZZ"), (b"", b"="), (b"", b".another"), (b"-", b""), (b"", b"+")],
)
def test_public_example_substring_never_proves_full_value(prefix, suffix):
    item = finding(PUBLIC, start=1 + len(prefix))
    assert observe_secret_source(item, prefix + PUBLIC + suffix).state == State.CANDIDATE


@pytest.mark.parametrize("path", ["tests/fixture.py", "docs/example.txt", "prod/app.py"])
def test_path_hint_and_fake_words_are_not_a_public_example(path):
    item = finding(path=path)
    fact = observe_secret_source(item, UNKNOWN)
    assert fact.state == State.CANDIDATE
    output = json.dumps(fact.to_dict()).encode()
    assert UNKNOWN not in output
    assert hashlib.sha256(UNKNOWN).hexdigest().encode() not in output


def test_normalised_redacted_adapter_coordinates_pair_control_marker():
    (item,) = read_gitleaks_json(FIXTURE, exit_code=23).findings
    fact = observe_secret_source(item, b"prefix " + MARKER + b"\n", configuration=CONFIG)
    assert (item.column_number, item.metadata["end_column"]) == (8, 35)
    assert fact.state == State.SYNTHETIC_MARKER
    assert fact.reference == SecretSourceReference.CONTROLLED_RULE
    assert MARKER not in json.dumps(fact.to_dict()).encode()


@pytest.mark.parametrize(
    "config",
    [
        None,
        b"junk",
        b"",
        b"[rules]",
        CONFIG.replace(b"regex = ", b"keywords = "),
        CONFIG.replace(MARKER, b".*"),
        CONFIG + b"\nsecretGroup = 1\n",
        CONFIG + CONFIG,
    ],
)
def test_control_marker_needs_exact_trusted_rule(config):
    item = finding(MARKER, rule="opensecgate-synthetic-marker")
    assert observe_secret_source(item, MARKER, configuration=config).state == State.CANDIDATE


def test_control_marker_does_not_override_another_rule():
    item = finding(MARKER)
    assert observe_secret_source(item, MARKER, configuration=CONFIG).state == State.CANDIDATE


def test_reference_syntax_observed_without_exposing_token_name():
    expression = b"${{ secrets.FICTIONAL_PRIVATE_NAME }}"
    item = finding(expression, path=".github/workflows/main.yml")
    fact = observe_secret_source(item, expression)
    assert fact.state == State.SECRET_REFERENCE
    assert fact.reference == SecretSourceReference.GITHUB_EXPRESSION
    assert b"FICTIONAL_PRIVATE_NAME" not in json.dumps(fact.to_dict()).encode()


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/extra/nested.yml",
        "README.md",
        "src/workflow.yaml",
        ".github/not-workflows/main.yml",
    ],
)
def test_reference_syntax_outside_scoped_workflow_remains_candidate(path):
    expression = b"${{ secrets.FICTIONAL_PRIVATE_NAME }}"
    assert (
        observe_secret_source(finding(expression, path=path), expression).state == State.CANDIDATE
    )


@pytest.mark.parametrize(
    "data",
    [None, b"", b"a", b"\x00" + UNKNOWN, b"\xc3\xa9" + UNKNOWN, b"\t" + UNKNOWN, b"x" * 1_000_001],
)
def test_unverifiable_source_does_not_claim_exact_span(data):
    assert observe_secret_source(finding(), data).state == State.UNVERIFIED


def test_multiline_and_missing_columns_are_not_inferred():
    item = finding()
    assert (
        observe_secret_source(
            replace(item, metadata={"end_line": 2, "end_column": 9}), UNKNOWN + b"\nsecond"
        ).state
        == State.UNVERIFIED
    )
    assert observe_secret_source(replace(item, metadata={}), UNKNOWN).state == State.UNVERIFIED
    assert (
        observe_secret_source(replace(item, column_number=None), UNKNOWN).state == State.UNVERIFIED
    )
    assert observe_secret_source(finding(line=2), UNKNOWN).state == State.UNVERIFIED


def test_match_over_limit_stays_unknown():
    value = b"x" * 513
    assert observe_secret_source(finding(value), value).state == State.UNVERIFIED


def test_wrong_finding_or_reference_rejected_without_echo():
    item = finding(PUBLIC)
    fact = observe_secret_source(item, PUBLIC)
    with pytest.raises(ValueError, match="Invalid native secret source fact"):
        validate_secret_source(fact, finding(PUBLIC, path="other.py"))
    with pytest.raises(ValueError):
        validate_secret_source(replace(fact, state=State.UNVERIFIED), item)
    with pytest.raises(ValueError):
        validate_secret_source(SecretSourceFact(item.finding_id, "SOURCE_SPAN_UNVERIFIED"), item)
    code = Finding(
        scanner=Scanner.SEMGREP,
        category=Category.CODE,
        rule_id="synthetic-rule",
        severity=Severity.INFO,
        message="Synthetic code.",
    )
    with pytest.raises(ValueError):
        observe_secret_source(code, PUBLIC)


def test_existing_gate_policy_unchanged_for_app_fixture_and_unknown():
    # Valid saved scanner records and reviewed path controls: independent of
    # source-interpretation facts, existing gate must BLOCK app and WARN others.
    item = read_gitleaks_json(FIXTURE, exit_code=23).findings[0]
    report = CombinedReport(
        tuple(
            ScanSummary(
                scanner,
                "1.0.0",
                23 if scanner == Scanner.GITLEAKS else 0,
                ScanStatus.SUCCESS,
                None,
                (0,) if scanner == Scanner.GITLEAKS else (),
            )
            for scanner in Scanner
        ),
        (item,),
        (),
    )
    policy = load_policy(ROOT / "policy.yml")
    for rules, expected in [
        (SecretLocationRules(application_paths=("example.txt",)), Decision.BLOCK),
        (SecretLocationRules(fixture_files=("example.txt",)), Decision.WARN),
        (SecretLocationRules(), Decision.WARN),
    ]:
        enriched = enrich_report(
            report, inputs=ContextInputs(as_of=date(2026, 12, 29), secret_rules=rules)
        )
        assert evaluate_report(enriched, policy).decision == expected
