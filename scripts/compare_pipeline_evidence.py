"""Verify and compare captured synthetic GitHub Actions/Jenkins report archives.

This does not launch either provider, scan anything, or authenticate an
archive's origin. The caller must also retain actual controller/run evidence.
"""

import argparse
import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path

SCENARIOS = {
    "clean": ("PASS", 0, "SUCCESS", 0, "SUCCESS"),
    "warn": ("WARN", 1, "SUCCESS", 1, "UNSTABLE"),
    "block": ("BLOCK", 2, "SUCCESS", 13, "FAILURE"),
    "invalid": ("BLOCK", 3, None, 0, "FAILURE"),
    "offline": ("BLOCK", 3, "PARTIAL", 5, "FAILURE"),
}
FILES = {
    "decision.json",
    "report.txt",
    "report.html",
    "report.sarif",
    "summary.md",
    "provenance.json",
    "complete.json",
}
MAX_BYTES = 64 * 1024 * 1024


def _require(condition):
    if not condition:
        raise ValueError("Incomplete or contradictory pipeline evidence")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _read_zip(path, *, offline_folder="offline"):
    result = {}
    _require(path.is_file() and path.stat().st_size <= MAX_BYTES)
    with zipfile.ZipFile(path) as archive:
        expected = {
            f"{offline_folder if scenario == 'offline' else scenario}/{filename}"
            for scenario in SCENARIOS
            for filename in FILES
        }
        members = archive.infolist()
        _require(len(members) == len(expected))
        _require({entry.filename for entry in members} == expected)
        _require(sum(x.file_size for x in members) <= MAX_BYTES)
        for entry in members:
            _require(not entry.is_dir() and not stat.S_ISLNK(entry.external_attr >> 16))
            _require(entry.file_size <= MAX_BYTES)
        for label, (decision, exit_code, status, count, _) in SCENARIOS.items():
            folder = offline_folder if label == "offline" else label
            raw = {name: archive.read(f"{folder}/{name}") for name in FILES}
            marker = json.loads(raw["complete.json"], object_pairs_hook=_unique)
            _require(
                type(marker) is dict and set(marker) == {"schema_version", "decision", "files"}
            )
            _require(
                type(marker["schema_version"]) is int
                and marker["schema_version"] == 1
                and marker["decision"] == decision
            )
            hashes = marker["files"]
            _require(type(hashes) is dict and set(hashes) == FILES - {"complete.json"})
            _require(
                all(
                    type(value) is str
                    and re.fullmatch(r"[a-f0-9]{64}", value)
                    and hashlib.sha256(raw[name]).hexdigest() == value
                    for name, value in hashes.items()
                )
            )
            report = json.loads(raw["decision.json"], object_pairs_hook=_unique)
            prov = json.loads(raw["provenance.json"], object_pairs_hook=_unique)
            _require(
                report["decision"] == decision
                and report["scan_status"] == status
                and len(report["findings"]) == count
            )
            _require(type(report["input_valid"]) is bool and type(report["is_clean"]) is bool)
            _require(report["is_clean"] is (label == "clean"))
            _require(report["input_valid"] is (label != "invalid"))
            mode = (
                "local_static_scan"
                if label == "offline"
                else "invalid_input"
                if label == "invalid"
                else "saved_report_replay"
            )
            _require(prov["mode"] == mode)
            result[label] = {
                "decision": decision,
                "exit_code_contract": exit_code,
                "scan_status": status,
                "findings": count,
                "as_of": report["as_of"],
                "provenance_mode": mode,
                "hashes": hashes,
                "complete_sha256": hashlib.sha256(raw["complete.json"]).hexdigest(),
            }
    return result


def compare(github_zip, jenkins_zip, jenkins_evidence):
    left, right = (
        _read_zip(Path(github_zip)),
        _read_zip(Path(jenkins_zip), offline_folder="offline-scan"),
    )
    source = Path(jenkins_evidence)
    _require(source.is_file() and source.stat().st_size <= 2 * 1024 * 1024)
    jenkins = json.loads(source.read_bytes(), object_pairs_hook=_unique)
    final = jenkins["attempts"][-1]
    builds = final["builds"]
    _require(len(builds) == len(SCENARIOS))
    controller = {row["number"]: row["result"] for row in jenkins["controller_api_final"]["builds"]}
    rows = []
    seen = set()
    for build in builds:
        label = "offline" if build["scenario"] == "offline-scan" else build["scenario"]
        _require(label in SCENARIOS and label not in seen)
        seen.add(label)
        decision, exit_code, _, _, jenkins_status = SCENARIOS[label]
        _require(
            build["verdict"] == decision
            and build["exit_code"] == exit_code
            and build["status"] == jenkins_status
            and controller[build["build"]] == jenkins_status
            and build["report_verified"] is True
            and build["verified_file_sha256"] == right[label]["hashes"]
            and build["completion_sha256"] == right[label]["complete_sha256"]
        )
        names = sorted(left[label]["hashes"])
        matching = [
            name for name in names if left[label]["hashes"][name] == right[label]["hashes"][name]
        ]
        rows.append(
            {
                "scenario": label,
                "decision": decision,
                "exit_code_contract": exit_code,
                "github_report": left[label],
                "jenkins_report": right[label],
                "jenkins_build": build["build"],
                "jenkins_actual_result": jenkins_status,
                "identical_output_files": matching,
                "differing_output_files": [name for name in names if name not in matching],
                "identical_completion_marker": left[label]["complete_sha256"]
                == right[label]["complete_sha256"],
            }
        )
    rows.sort(key=lambda row: list(SCENARIOS).index(row["scenario"]))
    return {
        "schema_version": 1,
        "scope": "Controlled synthetic evidence; archive integrity, not origin authentication",
        "github_archive_sha256": hashlib.sha256(Path(github_zip).read_bytes()).hexdigest(),
        "jenkins_archive_sha256": hashlib.sha256(Path(jenkins_zip).read_bytes()).hexdigest(),
        "jenkins_controller_version": jenkins["jenkins_version"],
        "jenkins_disposable_commit": final["disposable_fixture_commit"],
        "jenkins_disposable_tree": final["disposable_fixture_tree"],
        "verified_scenarios": len(rows),
        "identical_report_file_count": sum(len(row["identical_output_files"]) for row in rows),
        "compared_report_file_count": len(rows) * 6,
        "identical_completion_markers": sum(row["identical_completion_marker"] for row in rows),
        "scenarios": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github-artifact", type=Path, required=True)
    parser.add_argument("--jenkins-artifact", type=Path, required=True)
    parser.add_argument("--jenkins-evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = compare(args.github_artifact, args.jenkins_artifact, args.jenkins_evidence)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
        print(
            f"Verified {report['verified_scenarios']} scenarios; "
            f"{report['identical_report_file_count']}/{report['compared_report_file_count']} "
            "identical report hashes."
        )
        # A difference is explicit and fails the parity acceptance command.
        return (
            0
            if (
                report["identical_report_file_count"] == report["compared_report_file_count"]
                and report["identical_completion_markers"] == report["verified_scenarios"]
            )
            else 1
        )
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
        print("Pipeline evidence invalid or incomplete.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
