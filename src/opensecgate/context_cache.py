"""Explicitly trusted offline intelligence cache; never downloads or runs code."""

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path

from ._bounded_io import read_bounded_bytes
from .cli_inputs import InputError, _bounded_structure, _reject_constant, _unique, safe_path

_NAMES = {"kev": "kev.json", "epss": "epss.csv.gz"}
_MAX_FEED = 64 * 1024 * 1024
_SHA = re.compile(r"[a-f0-9]{64}")


def load_context_cache(inputs, directory, staging):
    """Copy each hash-checked feed into private staging, preserving independent failures.

    The operator controls the cache directory outside the project. A hash checks
    consistency with that trusted manifest, not publisher authenticity. Explicit
    context takes precedence; invalid caches never masquerade as clean evidence.
    """
    status = {key: {"state": "MISSING"} for key in _NAMES}
    existing = {"kev": inputs.kev_json, "epss": inputs.epss_csv}
    for key, path in existing.items():
        if path is not None:
            status[key] = {"state": "EXPLICIT_CONTEXT"}
    try:
        root = safe_path(directory, kind="directory")
    except (InputError, OSError, TypeError, ValueError):
        state = "INVALID" if Path(directory).exists() or Path(directory).is_symlink() else "MISSING"
        for key in _NAMES:
            if existing[key] is None:
                status[key] = {"state": state}
        return inputs, status
    try:
        raw = read_bounded_bytes(safe_path(root / "manifest.json"), 256 * 1024)
        if not raw or len(raw) > 256 * 1024:
            raise ValueError
        doc = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
        _bounded_structure(doc)
        if (type(doc) is not dict or set(doc) != {"schema_version", "feeds"}
                or type(doc["feeds"]) is not dict):
            raise ValueError
        if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
            raise ValueError
        if set(doc["feeds"]) - _NAMES.keys():
            raise ValueError
        manifest_digest = hashlib.sha256(raw).hexdigest()
    except (InputError, OSError, ValueError, TypeError, RecursionError):
        for key in _NAMES:
            if existing[key] is None:
                status[key] = {"state": "INVALID"}
        return inputs, status

    for key, filename in _NAMES.items():
        if existing[key] is not None or key not in doc["feeds"]:
            continue
        try:
            entry = doc["feeds"][key]
            if (
                type(entry) is not dict or set(entry) != {"sha256"}
                or type(entry["sha256"]) is not str or not _SHA.fullmatch(entry["sha256"])
            ):
                raise ValueError
            data = read_bounded_bytes(safe_path(root / filename), _MAX_FEED)
            if not data or len(data) > _MAX_FEED:
                raise ValueError
            digest = hashlib.sha256(data).hexdigest()
            if digest != entry["sha256"]:
                status[key] = {"state": "DIGEST_MISMATCH"}
                continue
            destination = Path(staging) / ("cached-" + filename)
            with destination.open("xb") as stream:
                stream.write(data)
            existing[key] = destination
            status[key] = {
                "state": "HASH_VERIFIED",
                "sha256": digest,
                "manifest_sha256": manifest_digest,
                "bytes": len(data),
            }
        except (InputError, OSError, ValueError, TypeError, RecursionError):
            status[key] = {"state": "INVALID"}
    # These freshness limits are conservative project defaults for the automatic
    # cache, not claims about a feed provider's service-level agreement.
    return replace(
        inputs, kev_json=existing["kev"], epss_csv=existing["epss"],
        kev_max_age_days=7 if status["kev"]["state"] == "HASH_VERIFIED" else None,
        epss_max_age_days=2 if status["epss"]["state"] == "HASH_VERIFIED" else None,
    ), status
