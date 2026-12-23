from pathlib import Path

import pytest

from opensecgate.adapters.gitleaks import read_gitleaks_json
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.secret_context import (
    SecretLocation,
    SecretLocationRules,
    classify_secret_locations,
)

RULES = SecretLocationRules(
    application_paths=("src", ".github/workflows", "app.py"),
    fixture_files=("tests/fixtures/synthetic.txt", "src/tests/fixtures/overlap.txt"),
)


def finding(path):
    return Finding(
        scanner=Scanner.GITLEAKS,
        category=Category.SECRET,
        rule_id="synthetic-marker",
        severity=Severity.UNKNOWN,
        message="Potential secret detected.",
        file_path=path,
    )


@pytest.mark.parametrize(
    ("path", "location", "reason"),
    [
        ("src/service.py", SecretLocation.APPLICATION, "APPLICATION_PATH"),
        (".github/workflows/deploy.yml", SecretLocation.APPLICATION, "APPLICATION_PATH"),
        ("app.py", SecretLocation.APPLICATION, "APPLICATION_PATH"),
        ("src/tests/fixtures/overlap.txt", SecretLocation.APPLICATION, "APPLICATION_PATH"),
        ("tests/fixtures/synthetic.txt", SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE"),
        ("tests/fixtures/synthetic.txt.backup", SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"),
        ("tests/fixtures/synthetic.txt/extra", SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"),
        ("tests/fixtures/other.txt", SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"),
        ("src-backup/service.py", SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"),
        ("SRC/service.py", SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"),
        (None, SecretLocation.UNKNOWN, "MISSING_LOCATION"),
    ],
)
def test_secret_location_uses_reviewed_paths(path, location, reason):
    item = finding(path)
    (result,) = classify_secret_locations([item], rules=RULES)
    assert result.to_dict() == {
        "finding_id": item.finding_id,
        "location": location,
        "reason": reason,
    }


@pytest.mark.parametrize(
    "path", ["/src", "src/../fixture", "src//app", "C:/app", "x%2Fapp", "tests/*", None]
)
def test_invalid_configuration_is_rejected(path):
    with pytest.raises(ValueError):
        SecretLocationRules(fixture_files=(path,))


def test_rules_are_immutable_and_input_strings_are_rejected():
    supplied = ["src"]
    rules = SecretLocationRules(application_paths=supplied)
    supplied.append("tests")
    assert rules.application_paths == ("src",)
    with pytest.raises(TypeError):
        SecretLocationRules(application_paths="src")


def test_redacted_adapter_output_continues_through_classifier():
    fixture = Path(__file__).parent / "fixtures/gitleaks/positive.json"
    outcome = read_gitleaks_json(fixture, exit_code=23)
    (item,) = outcome.findings
    (result,) = classify_secret_locations(
        outcome.findings, rules=SecretLocationRules(fixture_files=(item.file_path,))
    )
    assert result.location == SecretLocation.FIXTURE
    assert result.finding_id == item.finding_id
    assert set(result.to_dict()) == {"finding_id", "location", "reason"}


def test_default_rules_leave_location_unknown_and_skip_other_findings():
    code = Finding(
        scanner=Scanner.SEMGREP,
        category=Category.CODE,
        rule_id="synthetic-code",
        severity=Severity.INFO,
        message="Synthetic code.",
    )
    (result,) = classify_secret_locations([code, finding("tests/fixtures/synthetic.txt")])
    assert result.location == SecretLocation.UNKNOWN
