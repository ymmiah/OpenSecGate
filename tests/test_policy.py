"""Strict Stage 4.01 policy contract and fail-closed parser boundaries."""

import hashlib
import json
import os
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from opensecgate.models import Severity
from opensecgate.policy import Policy, PolicyValidationError, load_policy, parse_policy

_POLICY_FILE = Path(__file__).resolve().parents[1] / "policy.yml"
_EXPECTED = {
    "schema_version": 1,
    "severity": {
        "INFO": 0,
        "LOW": 10,
        "MEDIUM": 40,
        "HIGH": 70,
        "CRITICAL": 90,
        "UNKNOWN": 40,
    },
    "thresholds": {"warn": 40, "block": 70},
    "context_weights": {
        "dependency_direct": 5,
        "dependency_production": 10,
        "dependency_development": -10,
        "source_imported": 5,
        "epss_max": 20,
        "workflow_write_permissions": 10,
        "workflow_risky_triggers": 10,
        "workflow_unpinned_actions": 10,
    },
}


def _fresh():
    return json.loads(json.dumps(_EXPECTED))


def _default_text():
    return _POLICY_FILE.read_text(encoding="utf-8")


def _parse_dict(data):
    return parse_policy(yaml.safe_dump(data))


def test_default_policy_and_canonical_identity():
    actual = load_policy(_POLICY_FILE)
    assert actual.to_dict() == _EXPECTED
    canonical = json.dumps(_EXPECTED, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    assert actual.digest == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert actual.severity[Severity.HIGH] == 70


def test_semantically_equal_yaml_has_same_digest():
    expected = load_policy(_POLICY_FILE)
    differently_ordered = _parse_dict(dict(reversed(list(_EXPECTED.items()))))
    from_bytes = parse_policy(_default_text().encode("utf-8"))
    assert expected.digest == differently_ordered.digest == from_bytes.digest
    modified = _fresh()
    modified["context_weights"]["epss_max"] = 15
    assert _parse_dict(modified).digest != expected.digest


def test_direct_construction_copies_and_freezes_all_mappings():
    inputs = _fresh()
    policy = Policy(**inputs)
    inputs["severity"]["HIGH"] = 0
    inputs["thresholds"]["warn"] = 1
    inputs["context_weights"]["dependency_direct"] = 100
    assert policy.to_dict() == _EXPECTED
    for mapping in (policy.severity, policy.thresholds, policy.context_weights):
        with pytest.raises(TypeError):
            mapping[next(iter(mapping))] = 99
    with pytest.raises(FrozenInstanceError):
        policy.schema_version = 2
    exported = policy.to_dict()
    exported["severity"]["HIGH"] = 20
    assert policy.severity["HIGH"] == 70


@pytest.mark.parametrize("value", [None, True, False, 0, 2, -1, 1.0, "1"])
def test_version_rejected_by_constructor_and_yaml(value):
    data = _fresh()
    data["schema_version"] = value
    for construct in (lambda: Policy(**data), lambda: _parse_dict(data)):
        with pytest.raises(PolicyValidationError):
            construct()


@pytest.mark.parametrize("key", _EXPECTED)
def test_missing_top_level_field_rejected(key):
    data = _fresh()
    del data[key]
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize("field", ["severity", "thresholds", "context_weights"])
def test_missing_and_extra_nested_fields_rejected(field):
    data = _fresh()
    del data[field][next(iter(data[field]))]
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)
    data = _fresh()
    data[field]["unrecognised"] = 1
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize("field", ["severity", "thresholds", "context_weights"])
@pytest.mark.parametrize("value", [None, [], 1, False])
def test_nested_field_must_be_mapping(field, value):
    data = _fresh()
    data[field] = value
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize("value", [True, False, 40.0, "40", None, -1, 101, float("nan")])
def test_severity_requires_bounded_integer(value):
    data = _fresh()
    data["severity"]["MEDIUM"] = value
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)
    with pytest.raises(PolicyValidationError):
        Policy(**data)


@pytest.mark.parametrize("warn,block", [(0, 70), (40, 101), (70, 70), (71, 70), (True, 70)])
def test_threshold_boundary_rejected(warn, block):
    data = _fresh()
    data["thresholds"] = {"warn": warn, "block": block}
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize(
    "severity,value", [("INFO", 11), ("LOW", 41), ("HIGH", 91), ("UNKNOWN", 39)]
)
def test_severity_order_and_unknown_warn_floor(severity, value):
    data = _fresh()
    data["severity"][severity] = value
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize(
    "key", sorted(set(_EXPECTED["context_weights"]) - {"dependency_development"})
)
@pytest.mark.parametrize("value", [-1, 101, 1.5, True, "5"])
def test_positive_weight_sign_and_type(key, value):
    data = _fresh()
    data["context_weights"][key] = value
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


@pytest.mark.parametrize("value", [1, -101, -1.5, False, "-10"])
def test_development_weight_sign_and_type(value):
    data = _fresh()
    data["context_weights"]["dependency_development"] = value
    with pytest.raises(PolicyValidationError):
        _parse_dict(data)


def test_disabled_weights_and_bounded_sensitivity_values_permitted():
    data = _fresh()
    for key in data["context_weights"]:
        data["context_weights"][key] = 0
    assert _parse_dict(data).context_weights["dependency_development"] == 0
    data["context_weights"]["dependency_development"] = -15
    data["context_weights"]["epss_max"] = 30
    assert _parse_dict(data).context_weights["epss_max"] == 30


@pytest.mark.parametrize(
    "mutation",
    [
        lambda text: text + "schema_version: 1\n",
        lambda text: text.replace("  INFO: 0", "  INFO: 0\n  INFO: 0"),
        lambda text: text.replace("  INFO: 0", '  INFO: 0\n  "INFO": 0'),
        lambda text: text.replace("  INFO: 0", "  INFO: &value 0"),
        lambda text: text.replace("  LOW: 10", "  LOW: *unknown"),
        lambda text: text.replace("  LOW: 10", "  LOW: !!int 10"),
        lambda text: text.replace("  LOW: 10", "  LOW: !!python/object:Unknown {}"),
        lambda text: text.replace("  INFO: 0", "  <<: {INFO: 0}"),
        lambda text: text.replace("  INFO: 0", '  "<<": {INFO: 0}'),
        lambda text: text.replace("  INFO: 0", "  true: 0"),
        lambda text: text.replace("  LOW: 10", "  LOW: 012"),
        lambda text: text.replace("  LOW: 10", "  LOW: 0xa"),
        lambda text: text.replace("  LOW: 10", "  LOW: 1_0"),
        lambda text: text.replace("  LOW: 10", "  LOW: +10"),
        lambda text: text.replace("  LOW: 10", "  LOW: .inf"),
        lambda text: text + "---\n{}\n",
        lambda text: "%TAG !x! tag:example.test,2026:x/\n---\n" + text,
        lambda text: "%YAML 1.1\n---\n" + text,
        lambda text: text + "override: {live_secret: false, kev: false}\n",
        lambda text: text.replace("  LOW: 10", "  LOW: [10"),
        lambda text: text.replace("  LOW: 10", "  LOW: " + "[" * 40 + "10" + "]" * 40),
        lambda text: text.replace("  LOW: 10", "  LOW: [" + "0," * 257 + "]"),
    ],
)
def test_unsupported_or_ambiguous_yaml_rejected(mutation):
    with pytest.raises(PolicyValidationError):
        parse_policy(mutation(_default_text()))


@pytest.mark.parametrize("payload", [b"\xff", b"\x00", b"", [], None, "\ud800", "# " + "x" * 65536])
def test_invalid_or_oversized_document(payload):
    with pytest.raises(PolicyValidationError):
        parse_policy(payload)


def test_unknown_top_level_field_and_errors_do_not_echo_input():
    sentinel = "RAW_SENSITIVE_POLICY_VALUE"
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy(_default_text() + sentinel + ": 123\n")
    assert sentinel not in str(exc.value)
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy("schema_version: [" + sentinel)
    assert sentinel not in str(exc.value)
    assert sentinel not in str(exc.value.__cause__)


def test_missing_directory_and_unexpected_file_argument(tmp_path):
    for source in (tmp_path / "RAW_SENSITIVE_PATH", tmp_path, None):
        with pytest.raises(PolicyValidationError) as exc:
            load_policy(source)
        assert "RAW_SENSITIVE_PATH" not in str(exc.value)


def test_regular_file_size_limit_and_utf8(tmp_path):
    source = tmp_path / "policy.yml"
    source.write_bytes(b"x" * (65536 + 1))
    with pytest.raises(PolicyValidationError):
        load_policy(source)
    source.write_bytes(b"\xff")
    with pytest.raises(PolicyValidationError):
        load_policy(source)
    source.write_text(_default_text(), encoding="utf-8")
    assert load_policy(source).to_dict() == _EXPECTED


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO is not available on this platform")
def test_fifo_refused_without_reading(tmp_path):
    path = tmp_path / "pipe"
    os.mkfifo(path)
    with pytest.raises(PolicyValidationError):
        load_policy(path)
