"""Conservative local observations about a redacted Gitleaks finding.

Only inspect the same bounded native snapshot and the trusted scanner rule file.
No raw value, source snippet, digest of a candidate, token name or verification
request leaves this helper. These facts explain findings; none exempt a finding
from the existing secret-location safety policy.
"""

import hashlib
import re
import tomllib
from dataclasses import asdict, dataclass
from enum import StrEnum

from .models import Category, Finding, Scanner

_MAX_BYTES = 1_000_000  # Same limit as the native runner's source snapshot.
_MAX_MATCH_BYTES = 512
_LEFT_DELIMITERS = frozenset(b" \"'`=:;,()[]{}")
_RIGHT_DELIMITERS = frozenset(b" \"'`;,()[]{}")
_MARKER = b"OPENSECGATE_SYNTHETIC_MARKER"
_MARKER_RULE = "opensecgate-synthetic-marker"
# SHA-256 of two exact public example texts from AWS IAM documentation:
# https://docs.aws.amazon.com/en_gb/IAM/latest/UserGuide/id_credentials_access-keys.html
# The hashes are only used internally for exact string comparison. No hash of a
# scanned candidate is ever returned, and an exact public example is not proof
# that an arbitrary application would reject it as a credential.
_PUBLIC_EXAMPLES = frozenset(
    {
        "1a5d44a2dca19669d72edf4c4f1c27c4c1ca4b4408fbb17f6ce4ad452d78ddb3",
        "78314b11be2e581549ac1c4f616563fad3fdf0c3b71678f6e2299182080e0598",
    }
)
_REFERENCE = re.compile(rb"\$\{\{[ ]*secrets\.[A-Za-z_][A-Za-z0-9_]{0,99}[ ]*\}\}")


class SecretSourceState(StrEnum):
    UNVERIFIED = "SOURCE_SPAN_UNVERIFIED"
    CANDIDATE = "REDACTED_CANDIDATE_SPAN_OBSERVED"
    PUBLIC_EXAMPLE = "EXACT_DOCUMENTED_PUBLIC_EXAMPLE_OBSERVED"
    SYNTHETIC_MARKER = "EXACT_CONTROLLED_MARKER_RULE_OBSERVED"
    SECRET_REFERENCE = "EXACT_SECRET_REFERENCE_SYNTAX_OBSERVED"


class SecretSourceReference(StrEnum):
    AWS_IAM = "AWS_IAM_PUBLIC_EXAMPLES"
    CONTROLLED_RULE = "OPENSECGATE_CONTROLLED_MARKER_RULE"
    GITHUB_EXPRESSION = "GITHUB_ACTIONS_SECRET_EXPRESSION_SYNTAX"


_REFERENCES = {
    SecretSourceState.PUBLIC_EXAMPLE: SecretSourceReference.AWS_IAM,
    SecretSourceState.SYNTHETIC_MARKER: SecretSourceReference.CONTROLLED_RULE,
    SecretSourceState.SECRET_REFERENCE: SecretSourceReference.GITHUB_EXPRESSION,
}


@dataclass(frozen=True, slots=True)
class SecretSourceFact:
    finding_id: str
    state: SecretSourceState
    reference: SecretSourceReference | None = None

    def to_dict(self):
        return asdict(self)


def _is_gitleaks(finding):
    return finding.scanner == Scanner.GITLEAKS and finding.category == Category.SECRET


def _has_span(finding):
    return (
        finding.file_path is not None
        and finding.line_number is not None
        and finding.column_number is not None
        and finding.metadata.get("end_line") == finding.line_number
        and finding.metadata.get("end_column") is not None
    )


def _workflow(finding):
    return (
        finding.file_path.startswith(".github/workflows/")
        and finding.file_path.count("/") == 2
        and finding.file_path.endswith((".yml", ".yaml"))
    )


def validate_secret_source(fact: SecretSourceFact, finding: Finding) -> None:
    """Check a native fact is tightly paired with its original scanner finding."""
    if (
        type(fact) is not SecretSourceFact
        or not _is_gitleaks(finding)
        or fact.finding_id != finding.finding_id
        or not isinstance(fact.state, SecretSourceState)
        or (fact.reference is not None and not isinstance(fact.reference, SecretSourceReference))
        or fact.reference != _REFERENCES.get(fact.state)
        or (fact.state != SecretSourceState.UNVERIFIED and not _has_span(finding))
        or (fact.state == SecretSourceState.SYNTHETIC_MARKER and finding.rule_id != _MARKER_RULE)
        or (fact.state == SecretSourceState.SECRET_REFERENCE and not _workflow(finding))
    ):
        raise ValueError("Invalid native secret source fact")


def _span(finding, data):
    if not _has_span(finding) or type(data) is not bytes or len(data) > _MAX_BYTES:
        return None
    lines = data.split(b"\n")
    if finding.line_number > len(lines):
        return None
    line = lines[finding.line_number - 1].removesuffix(b"\r")
    # Gitleaks reports one-based inclusive byte positions. Only a single
    # printable ASCII line is accepted here: no decoded, Unicode, tab-expanded,
    # multi-line or ambiguous coordinates are interpreted.
    if not line or any(char < 32 or char > 126 for char in line):
        return None
    start = finding.column_number - 1
    end = finding.metadata["end_column"]
    if not (0 <= start < end <= len(line)) or end - start > _MAX_MATCH_BYTES:
        return None
    # Exact delimited values only. A public example substring of a larger
    # candidate is never enough to recognise an example or control marker.
    bounded = (start == 0 or line[start - 1] in _LEFT_DELIMITERS) and (
        end == len(line) or line[end] in _RIGHT_DELIMITERS
    )
    return line[start:end], bounded


def _controlled_rule(configuration):
    """Recognise only the literal marker rule in the trusted in-use config."""
    if type(configuration) is not bytes or len(configuration) > _MAX_BYTES:
        return False
    try:
        rules = tomllib.loads(configuration.decode("utf-8")).get("rules", [])
        if type(rules) is not list or any(type(row) is not dict for row in rules):
            return False
        matched = [row for row in rules if row.get("id") == _MARKER_RULE]
        return (
            len(matched) == 1
            and set(matched[0]) == {"id", "description", "regex"}
            and matched[0]["regex"] == _MARKER.decode("ascii")
        )
    except (ValueError, TypeError, RecursionError):
        return False


def observe_secret_source(
    finding: Finding,
    data: bytes | None,
    *,
    configuration: bytes | None = None,
) -> SecretSourceFact:
    """Describe only an exact span, from the validated unchanged native snapshot.

    The caller supplies bytes bounded to the original scanned file and (for the
    controlled marker only) the actual external Gitleaks configuration. Never
    infer deployment, credential liveness, revocation or safety. Even a known
    example in application source remains subject to the existing BLOCK rule.
    """
    if not _is_gitleaks(finding):
        raise ValueError("Expected a Gitleaks secret finding")
    span = _span(finding, data)
    state = SecretSourceState.UNVERIFIED
    if span is not None:
        candidate, bounded = span
        state = SecretSourceState.CANDIDATE
        if bounded and hashlib.sha256(candidate).hexdigest() in _PUBLIC_EXAMPLES:
            state = SecretSourceState.PUBLIC_EXAMPLE
        elif (
            bounded
            and finding.rule_id == _MARKER_RULE
            and candidate == _MARKER
            and _controlled_rule(configuration)
        ):
            state = SecretSourceState.SYNTHETIC_MARKER
        elif bounded and _workflow(finding) and _REFERENCE.fullmatch(candidate):
            state = SecretSourceState.SECRET_REFERENCE
    fact = SecretSourceFact(finding.finding_id, state, _REFERENCES.get(state))
    validate_secret_source(fact, finding)
    return fact
