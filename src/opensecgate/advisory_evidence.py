"""Read bounded advisory facts from a verified local OSV archive.

No raw details, scripts, references, or automatic upgrades are emitted.
"""
import json
import re
import zipfile
from dataclasses import asdict, dataclass

from packaging.version import InvalidVersion, Version

from .dependency_context import _json_object, _pypi_name, _reject_constant
from .models import Scanner

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,511}")
_SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}")
_SHA = re.compile(r"[0-9a-f]{64}")
_NPM_STABLE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_MAX_RECORD = 1_000_000


@dataclass(frozen=True, slots=True)
class AdvisoryFact:
    advisory_id: str
    package_name: str
    package_version: str
    ecosystem: str
    archive_sha256: str
    title: str | None
    fixed_boundary: str | None
    affected_evidence: str

    def to_dict(self):
        return asdict(self)


def _version(value, ecosystem):
    if value == "0":
        raise ValueError("Introduced sentinel only")
    if type(value) is not str or not _SAFE_VERSION.fullmatch(value):
        raise ValueError("Unsupported version")
    if ecosystem == "PyPI":
        return Version(value)
    match = _NPM_STABLE.fullmatch(value)
    if ecosystem != "npm" or not match:
        raise ValueError("Unsupported version range")
    return tuple(map(int, match.groups()))


def _title(value):
    if (
        type(value) is str and 1 <= len(value) <= 240
        and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)
        and all(c.isprintable() for c in value)
        and not any(token in value for token in ("<", ">", "http://", "https://", "```"))
    ):
        return value.strip() or None
    return None


def _interval(events, installed, ecosystem):
    """Return only matching interval boundaries from understood ordered events."""
    if type(events) is not list or not events or len(events) > 1024:
        raise ValueError("Unsupported events")
    start = current = None
    opened = False
    matches = []
    for event in events:
        if type(event) is not dict or len(event) != 1:
            raise ValueError("Unsupported event")
        key, literal = next(iter(event.items()))
        if key not in {"introduced", "fixed", "last_affected", "limit"}:
            raise ValueError("Unsupported event kind")
        boundary = None if key == "introduced" and literal == "0" else _version(literal, ecosystem)
        if boundary is None and current is not None:
            raise ValueError("Invalid introduced sentinel")
        if boundary is not None and current is not None and boundary < current:
            raise ValueError("Unordered events")
        if boundary is not None:
            current = boundary
        if key == "introduced":
            if opened:
                raise ValueError("Overlapping intervals")
            start, opened = boundary, True
            continue
        if not opened:
            raise ValueError("Missing introduction")
        if (start is None or installed >= start) and (
            installed <= boundary if key == "last_affected" else installed < boundary
        ):
            matches.append(literal if key == "fixed" else None)
        opened = False
    if opened and (start is None or installed >= start):
        matches.append(None)
    return matches


def read_advisory(archive, digest, finding):
    """Cross-check an exact original advisory ID and installed version."""
    if finding.scanner != Scanner.OSV or not _ID.fullmatch(finding.rule_id):
        return None
    ecosystem = finding.package_ecosystem
    if ecosystem not in ("PyPI", "npm") or not finding.package_name:
        return None
    try:
        info = archive.getinfo(finding.rule_id + ".json")
        if info.file_size > _MAX_RECORD:
            return None
        with archive.open(info) as stream:
            raw = stream.read(_MAX_RECORD + 1)
        if len(raw) > _MAX_RECORD:
            return None
        record = json.loads(raw, object_pairs_hook=_json_object, parse_constant=_reject_constant)
        if record["id"] != finding.rule_id or record.get("withdrawn"):
            return None
        installed = _version(finding.package_version, ecosystem)
        matched = []
        listed = False
        uncertain = False
        for item in record["affected"]:
            package = item["package"]
            name = package["name"]
            actual = finding.package_name
            if ecosystem == "PyPI":
                name, actual = _pypi_name(name), _pypi_name(actual)
            if package["ecosystem"] != ecosystem or name != actual:
                continue
            versions = item.get("versions", [])
            if type(versions) is not list:
                uncertain = True
                continue
            listed |= finding.package_version in versions
            for interval in item.get("ranges", []):
                if interval["type"] not in {"ECOSYSTEM", "SEMVER"}:
                    uncertain = True
                    continue
                try:
                    matched.extend(_interval(interval["events"], installed, ecosystem))
                except (ValueError, InvalidVersion, TypeError):
                    uncertain = True
        if not matched and not listed:
            return None
        fixed = None
        if matched and not uncertain and None not in matched and len(set(matched)) == 1:
            fixed = matched[0]
        return AdvisoryFact(
            finding.rule_id, finding.package_name, finding.package_version, ecosystem,
            digest, _title(record.get("summary")), fixed,
            "AFFECTED_RANGE_MATCH" if matched else "AFFECTED_VERSION_LIST",
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile,
            RecursionError):
        return None


def validate_advisory(fact, finding):
    """Ensure exported facts remain paired with the exact normalized finding."""
    if (
        type(fact) is not AdvisoryFact or finding.scanner != Scanner.OSV
        or (fact.advisory_id, fact.package_name, fact.package_version, fact.ecosystem)
        != (finding.rule_id, finding.package_name, finding.package_version, finding.package_ecosystem)
        or not _SHA.fullmatch(fact.archive_sha256)
        or (fact.title is not None and _title(fact.title) != fact.title)
        or fact.affected_evidence not in {"AFFECTED_RANGE_MATCH", "AFFECTED_VERSION_LIST"}
    ):
        raise ValueError("Unpaired advisory evidence")
    if fact.fixed_boundary is not None and (
        fact.affected_evidence != "AFFECTED_RANGE_MATCH"
        or _version(fact.fixed_boundary, fact.ecosystem)
        <= _version(fact.package_version, fact.ecosystem)
    ):
        raise ValueError("Invalid fixed boundary")
