"""Bounded, dated, operator-trusted OSV database snapshots; no network access."""
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path

from ._bounded_io import open_regular_binary, read_bounded_bytes
from .cli_inputs import safe_path
from .dependency_context import _json_object, _reject_constant

_MAX_ARCHIVE = 300_000_000
_DIGEST = re.compile(r"[a-f0-9]{64}")
_SUPPORTED = {"PyPI", "npm"}


@dataclass(frozen=True, slots=True)
class DatabaseEvidence:
    ecosystem: str
    status: str
    source_date: str | None = None
    sha256: str | None = None
    bytes: int | None = None

    def to_dict(self):
        return asdict(self)


def stage_databases(root, destination, ecosystems, as_of):
    """Verify exact bytes and stage only required databases in a private directory.

    A stale verified database can retain positive findings, but cannot establish
    complete current coverage. Future, missing, or tampered archives are not used.
    """
    wanted = sorted(set(ecosystems))
    if not wanted or not set(wanted) <= _SUPPORTED:
        raise ValueError("Unsupported OSV cache scope")
    if not Path(root).exists():
        return tuple(DatabaseEvidence(key, "MISSING") for key in wanted)
    try:
        root = safe_path(root, kind="directory")
        raw = read_bounded_bytes(safe_path(root / "manifest.json"), 65536)
        if len(raw) > 65536:
            raise ValueError
        doc = json.loads(raw, object_pairs_hook=_json_object, parse_constant=_reject_constant)
        if (type(doc) is not dict or set(doc) != {"schema_version", "databases"}
                or type(doc["schema_version"]) is not int or doc["schema_version"] != 1
                or type(doc["databases"]) is not dict
                or not set(doc["databases"]) <= _SUPPORTED):
            raise ValueError
    except (OSError, ValueError, TypeError, RecursionError):
        return tuple(DatabaseEvidence(key, "INVALID") for key in wanted)
    records = []
    for key in wanted:
        row = doc["databases"].get(key)
        if row is None:
            records.append(DatabaseEvidence(key, "MISSING"))
            continue
        try:
            if (type(row) is not dict or set(row) != {"sha256", "bytes", "source_date"}
                    or type(row["sha256"]) is not str or not _DIGEST.fullmatch(row["sha256"])
                    or type(row["bytes"]) is not int or not 0 < row["bytes"] <= _MAX_ARCHIVE
                    or type(row["source_date"]) is not str):
                raise ValueError
            day = date.fromisoformat(row["source_date"])
            if day.isoformat() != row["source_date"]:
                raise ValueError
            if day > as_of:
                records.append(DatabaseEvidence(key, "FUTURE", day.isoformat()))
                continue
            source = safe_path(root / "osv-scalibr" / key / "all.zip")
            output = destination / "osv-scalibr" / key / "all.zip"
            output.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            count = 0
            with open_regular_binary(source) as stream, output.open("xb") as dest:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    count += len(block)
                    if count > row["bytes"]:
                        raise ValueError
                    digest.update(block)
                    dest.write(block)
            if count != row["bytes"] or digest.hexdigest() != row["sha256"]:
                records.append(DatabaseEvidence(key, "DIGEST_MISMATCH"))
                continue
            status = "STALE" if (as_of - day).days > 7 else "VERIFIED"
            records.append(DatabaseEvidence(key, status, day.isoformat(), row["sha256"], count))
        except (OSError, ValueError, TypeError, RecursionError):
            records.append(DatabaseEvidence(key, "INVALID"))
    return tuple(records)


def unchanged_databases(root, records):
    """Recheck staged bytes after scanner execution; reject mutable provenance."""
    for row in records:
        if row.status not in {"VERIFIED", "STALE"}:
            continue
        try:
            file = safe_path(root / "osv-scalibr" / row.ecosystem / "all.zip")
            if file.stat().st_size != row.bytes:
                return False
            with open_regular_binary(file) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != row.sha256:
                    return False
        except (OSError, ValueError, TypeError):
            return False
    return True
