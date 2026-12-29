"""Copy only verified synthetic Stage 5 reports for explicit CI evidence upload."""

import json
import os
import shutil
import sys
from pathlib import Path

from action_entry import verified_report


def collect(temp, destination):
    temp = temp.resolve(strict=True)
    destination.mkdir(mode=0o700)
    for label, code in (("CLEAN", 0), ("WARN", 1), ("BLOCK", 2), ("INVALID", 3), ("OFFLINE", 3)):
        raw = os.environ.get(f"{label}_REPORTS")
        if not raw:
            continue
        source = Path(raw).resolve(strict=True)
        if not source.is_relative_to(temp):
            raise ValueError("Report source outside runner temporary storage")
        _, _, verified = verified_report(source, code, "scan" if label == "OFFLINE" else "evaluate")
        if not verified:
            raise ValueError("Invalid acceptance evidence")
        target = destination / label.lower()
        target.mkdir()
        marker = json.loads((source / "complete.json").read_text(encoding="utf-8"))
        for name in (*marker["files"], "complete.json"):
            shutil.copyfile(source / name, target / name)


if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]))
