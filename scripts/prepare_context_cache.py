"""Prepare a verified offline intelligence cache from operator-downloaded public files."""

import argparse
import hashlib
import json
import tempfile
from datetime import date
from pathlib import Path

from opensecgate._bounded_io import read_bounded_bytes
from opensecgate.cli_inputs import safe_path
from opensecgate.exploitation_context import enrich_exploitation


def prepare_cache(kev, epss, output, as_of):
    """Validate an immutable staging copy before publishing a new cache.

    This command never downloads, queries a target or executes project code.
    Preserve older cache directories for reproducible evidence dates.
    """
    output = Path(output)
    safe_path(output.parent, kind="directory")
    if output.exists() or output.is_symlink() or output.name in ("", ".", ".."):
        raise ValueError("Output must be a new cache directory")
    sources = {"kev": (kev, "kev.json"), "epss": (epss, "epss.csv.gz")}
    limit = 64 * 1024 * 1024
    with tempfile.TemporaryDirectory(prefix="opensecgate-intel-") as work:
        stage = Path(work)
        feeds = {}
        for key, (source, filename) in sources.items():
            payload = read_bounded_bytes(safe_path(source), limit)
            if not payload or len(payload) > limit:
                raise ValueError("Feed exceeds permitted bounds")
            (stage / filename).write_bytes(payload)
            feeds[key] = {"sha256": hashlib.sha256(payload).hexdigest()}
        report = enrich_exploitation(
            [], as_of=as_of, kev_json=stage / "kev.json", epss_csv=stage / "epss.csv.gz"
        )
        if report.kev.status != "AVAILABLE" or report.epss.status != "AVAILABLE":
            raise ValueError("Feed structure or evidence date is invalid")
        output.mkdir(mode=0o700, exist_ok=False)
        for _, filename in sources.values():
            with (output / filename).open("xb") as stream:
                stream.write((stage / filename).read_bytes())
        # Publish the manifest last. An interrupted import can never be consumed.
        with (output / "manifest.json").open("x", encoding="utf-8") as stream:
            stream.write(json.dumps({"schema_version": 1, "feeds": feeds}, indent=2) + "\n")
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kev", type=Path, required=True)
    parser.add_argument("--epss", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--as-of", type=date.fromisoformat, required=True)
    args = parser.parse_args()
    try:
        report = prepare_cache(args.kev, args.epss, args.output, args.as_of)
    except (OSError, ValueError, TypeError):
        parser.exit(2, "Cache import rejected: invalid data, date or destination.\n")
    print(f"KEV {report.kev.date}; EPSS {report.epss.date}; local cache prepared.")


if __name__ == "__main__":
    main()
