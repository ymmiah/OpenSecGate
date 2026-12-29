"""Read and validate the versioned, deterministic Stage 4 scoring policy."""

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from types import MappingProxyType

import yaml

from .models import Severity

_MAX_BYTES = 64 * 1024
_MAX_DEPTH = 16
_MAX_NODES = 256
_FIELDS = frozenset({"schema_version", "severity", "thresholds", "context_weights"})
_SEVERITIES = frozenset(item.value for item in Severity)
_SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_THRESHOLDS = frozenset({"warn", "block"})
_CONTEXT_WEIGHTS = frozenset(
    {
        "dependency_direct",
        "dependency_production",
        "dependency_development",
        "source_imported",
        "epss_max",
        "workflow_write_permissions",
        "workflow_risky_triggers",
        "workflow_unpinned_actions",
    }
)
_DECIMAL_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]{0,2})")


class PolicyValidationError(ValueError):
    """Invalid policy; errors name trusted fields, never supplied values or paths."""


def _invalid(field_name: str) -> PolicyValidationError:
    return PolicyValidationError(f"Invalid policy: {field_name}")


class _PolicyLoader(yaml.SafeLoader):
    """Restrict YAML to a small, bounded set of unambiguous data constructs."""

    def __init__(self, stream):
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0

    def compose_document(self):
        event = self.peek_event()
        if getattr(event, "tags", None) or getattr(event, "version", None):
            raise _invalid("YAML directives are unsupported")
        return super().compose_document()

    def compose_node(self, parent, index):
        event = self.peek_event()
        if getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise _invalid("YAML anchors, aliases and explicit tags are unsupported")
        self._depth += 1
        self._nodes += 1
        try:
            if self._depth > _MAX_DEPTH or self._nodes > _MAX_NODES:
                raise _invalid("YAML document exceeds structural limits")
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            if key_node.tag != "tag:yaml.org,2002:str":
                raise _invalid("YAML mapping keys must be strings")
            key = self.construct_object(key_node, deep=deep)
            if type(key) is not str or key == "<<" or key in result:
                raise _invalid("Unsupported or duplicate YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result

    def construct_policy_integer(self, node):
        value = self.construct_scalar(node)
        if not _DECIMAL_INTEGER.fullmatch(value):
            raise _invalid("YAML integers must use bounded decimal notation")
        return int(value, 10)


_PolicyLoader.add_constructor("tag:yaml.org,2002:int", _PolicyLoader.construct_policy_integer)


def _mapping(value, keys: frozenset[str], field_name: str) -> dict:
    if not isinstance(value, Mapping):
        raise _invalid(field_name)
    if any(not isinstance(key, str) for key in value) or set(value) != keys:
        raise _invalid(field_name)
    return {str(key): item for key, item in value.items()}


def _integer(value, low: int, high: int, field_name: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise _invalid(field_name)
    return value


@dataclass(frozen=True, slots=True)
class Policy:
    """Validated immutable scoring policy; fixed safety rules live outside it."""

    schema_version: int
    severity: Mapping[str, int]
    thresholds: Mapping[str, int]
    context_weights: Mapping[str, int]
    digest: str = field(init=False)

    def __post_init__(self):
        _integer(self.schema_version, 1, 1, "schema_version")
        severity = _mapping(self.severity, _SEVERITIES, "severity")
        thresholds = _mapping(self.thresholds, _THRESHOLDS, "thresholds")
        weights = _mapping(self.context_weights, _CONTEXT_WEIGHTS, "context_weights")
        for value in severity.values():
            _integer(value, 0, 100, "severity")
        for value in thresholds.values():
            _integer(value, 1, 100, "thresholds")
        if thresholds["warn"] >= thresholds["block"]:
            raise _invalid("threshold ordering")
        if any(severity[lower] > severity[upper] for lower, upper in pairwise(_SEVERITY_ORDER)):
            raise _invalid("severity ordering")
        if severity["UNKNOWN"] < thresholds["warn"]:
            raise _invalid("UNKNOWN severity must reach at least WARN")
        for key, value in weights.items():
            low, high = (-100, 0) if key == "dependency_development" else (0, 100)
            _integer(value, low, high, "context_weights")

        object.__setattr__(self, "severity", MappingProxyType(severity))
        object.__setattr__(self, "thresholds", MappingProxyType(thresholds))
        object.__setattr__(self, "context_weights", MappingProxyType(weights))
        canonical = json.dumps(
            self.to_dict(), sort_keys=True, ensure_ascii=True, separators=(",", ":")
        )
        object.__setattr__(self, "digest", hashlib.sha256(canonical.encode("utf-8")).hexdigest())

    def to_dict(self) -> dict:
        """Return a detached dictionary; digest describes the semantic policy only."""
        return {
            "schema_version": self.schema_version,
            "severity": dict(self.severity),
            "thresholds": dict(self.thresholds),
            "context_weights": dict(self.context_weights),
        }


def parse_policy(text: str | bytes) -> Policy:
    """Accept a single bounded UTF-8 YAML document in the exact v1 schema."""
    if not isinstance(text, (str, bytes)):
        raise _invalid("YAML input")
    try:
        if len(text) > _MAX_BYTES:
            raise _invalid("document size")
        payload = text.encode("utf-8") if isinstance(text, str) else text
        if len(payload) > _MAX_BYTES:
            raise _invalid("document size")
        document = yaml.load(payload.decode("utf-8"), Loader=_PolicyLoader)
    except PolicyValidationError:
        raise
    except (UnicodeError, yaml.YAMLError, ValueError, TypeError, OverflowError, RecursionError):
        raise _invalid("YAML document") from None
    values = _mapping(document, _FIELDS, "top-level fields")
    return Policy(**values)


def load_policy(path: str | Path) -> Policy:
    """Read a regular policy file, with byte bounds and no special-file reads."""
    if not isinstance(path, (str, Path)):
        raise _invalid("policy file")
    try:
        source = Path(path)
        # Check before opening (notably on platforms without O_NONBLOCK).
        if not stat.S_ISREG(source.stat().st_mode):
            raise _invalid("policy file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(source, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise _invalid("policy file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                payload = stream.read(_MAX_BYTES + 1)
        finally:
            os.close(fd)
    except PolicyValidationError:
        raise
    except (OSError, ValueError, TypeError):
        raise _invalid("policy file") from None
    return parse_policy(payload)
