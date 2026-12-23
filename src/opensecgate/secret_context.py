"""Classify the reported location of redacted secret findings."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from .models import Category, Finding, _path


class SecretLocation(StrEnum):
    APPLICATION = "APPLICATION"
    FIXTURE = "FIXTURE"
    UNKNOWN = "UNKNOWN"


def _validate_paths(paths):
    if not isinstance(paths, (tuple, list)):
        raise TypeError("Expected a list or tuple of repository-relative paths")
    for path in paths:
        if not isinstance(path, str) or any(char in path for char in "%*?[]"):
            raise ValueError("Expected a literal repository-relative path")
        _path(path)
    return tuple(sorted(set(paths)))


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretLocationRules:
    """Trusted application roots or files and exact, reviewed fixture files."""

    application_paths: tuple[str, ...] = ()
    fixture_files: tuple[str, ...] = ()
    _fixtures: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "application_paths", _validate_paths(self.application_paths))
        object.__setattr__(self, "fixture_files", _validate_paths(self.fixture_files))
        object.__setattr__(self, "_fixtures", frozenset(self.fixture_files))

    def classify(self, path: str | None) -> tuple[SecretLocation, str]:
        if path is None:
            return SecretLocation.UNKNOWN, "MISSING_LOCATION"
        if any(path == root or path.startswith(root + "/") for root in self.application_paths):
            return SecretLocation.APPLICATION, "APPLICATION_PATH"
        if path in self._fixtures:
            return SecretLocation.FIXTURE, "REVIEWED_FIXTURE_FILE"
        return SecretLocation.UNKNOWN, "UNCLASSIFIED_PATH"


@dataclass(frozen=True, slots=True)
class SecretContext:
    finding_id: str
    location: SecretLocation
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "finding_id": self.finding_id,
            "location": self.location.value,
            "reason": self.reason,
        }


def classify_secret_locations(
    findings: Iterable[Finding], *, rules: SecretLocationRules = SecretLocationRules()
) -> tuple[SecretContext, ...]:
    """Attach location evidence in finding order, using only normalised paths."""
    return tuple(
        SecretContext(finding.finding_id, *rules.classify(finding.file_path))
        for finding in findings
        if finding.category == Category.SECRET
    )
