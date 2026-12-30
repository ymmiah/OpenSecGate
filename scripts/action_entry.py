"""GitHub Action boundary: pass input arguments as data and publish fixed outputs."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def _project(path):
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    source = workspace / path
    # The scanner wrapper checks every original path component for symlinks.
    if not source.resolve(strict=True).is_relative_to(workspace):
        raise ValueError("Project is outside the caller workspace")
    return source


def _read_file(path, limit):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Report is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or (actual.st_dev, actual.st_ino) != (
            before.st_dev,
            before.st_ino,
        ):
            raise ValueError("Report changed before opening")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Report exceeds output limit")
        return data
    finally:
        os.close(fd)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate report field")
        result[key] = value
    return result


def _read_json(path, limit):
    return json.loads(_read_file(path, limit), object_pairs_hook=_unique)


_SCANNERS = {"semgrep", "osv-scanner", "gitleaks", "zizmor"}
_RANK = {"PASS": 0, "WARN": 1, "BLOCK": 2}
_REPORT_FIELDS = {
    "as_of",
    "conflicting_ids",
    "context_coverage",
    "decision",
    "findings",
    "input_valid",
    "is_clean",
    "policy_digest",
    "reasons",
    "scan_is_clean",
    "scan_status",
    "scans",
    "schema_version",
    "snapshots",
    "source_details_included",
}


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _check(condition):
    if not condition:
        raise ValueError("Contradictory decision artifact")


_CONTEXT_DIMENSIONS = {
    "dependency_role", "dependency_scope", "source_import", "exploitation",
    "secret_location", "workflow_privilege",
}
_CONTEXT_STATES = {"KNOWN", "PARTIAL", "UNKNOWN", "NOT_APPLICABLE"}


def _validate_context_counts(report):
    """Check the new report-wide context totals against per-finding evidence."""
    coverage = report["context_coverage"]
    if not report["source_details_included"]:
        _check(coverage is None)
        _check(all(type(row) is dict and row.get("context_dimensions") is None
                   for row in report["findings"]))
        return
    _check(type(coverage) is dict and set(coverage) == _CONTEXT_DIMENSIONS)
    calculated = {key: dict.fromkeys(_CONTEXT_STATES, 0) for key in _CONTEXT_DIMENSIONS}
    for row in report["findings"]:
        _check(type(row) is dict)
        states = row.get("context_dimensions")
        _check(type(states) is dict and set(states) == _CONTEXT_DIMENSIONS)
        applicable = {
            "code": set(), "dependency": {"dependency_role", "dependency_scope",
                                         "source_import", "exploitation"},
            "secret": {"secret_location"}, "workflow": {"workflow_privilege"},
        }.get(row.get("category"))
        _check(applicable is not None)
        evidence = row.get("context")
        _check(type(evidence) is dict)

        def combine(parts):
            _check(all(state in {"KNOWN", "UNKNOWN", "NOT_APPLICABLE"} for state in parts))
            if all(state == "NOT_APPLICABLE" for state in parts):
                return "NOT_APPLICABLE"
            if all(state == "KNOWN" for state in parts):
                return "KNOWN"
            return "PARTIAL" if "KNOWN" in parts else "UNKNOWN"

        expected = {key: evidence[key]["state"] for key in (
            "dependency_role", "dependency_scope", "source_import", "secret_location"
        )}
        exploit = evidence["exploitation"]
        epss = [cve["epss_probability"]["state"] for cve in exploit["cves"]]
        expected["exploitation"] = combine(
            [exploit["kev_listed"]["state"], *(epss or [exploit["epss_state"]])]
        )
        workflow = evidence["workflow_privilege"]
        expected["workflow_privilege"] = combine([
            workflow[key]["state"] for key in ("write_permissions", "risky_triggers",
                                              "unpinned_actions")
        ])
        _check(states == expected)
        for key, state in states.items():
            _check(type(state) is str and state in _CONTEXT_STATES)
            _check((key in applicable) == (state != "NOT_APPLICABLE"))
            calculated[key][state] += 1
    for key, counts in coverage.items():
        _check(type(counts) is dict and set(counts) == _CONTEXT_STATES)
        _check(all(type(value) is int and value >= 0 for value in counts.values()))
        _check(counts == calculated[key])


def _validate_decision(report, provenance, sarif, code, expected_mode):
    """Check the serialized wire boundary independently of the core renderer."""
    expected = {0: "PASS", 1: "WARN", 2: "BLOCK", 3: "BLOCK"}[code]
    _check(type(report) is dict and set(report) == _REPORT_FIELDS)
    _check(type(report["schema_version"]) is int and report["schema_version"] == 1)
    _check(report["decision"] == expected)
    for field in ("input_valid", "is_clean", "scan_is_clean", "source_details_included"):
        _check(type(report[field]) is bool)
    for field in ("findings", "reasons", "scans", "conflicting_ids"):
        _check(type(report[field]) is list)
    _check(bool(report["reasons"]))
    _validate_context_counts(report)
    _check(type(report["snapshots"]) is dict and set(report["snapshots"]) == {"kev", "epss"})
    _check(type(provenance) is dict)
    mode = provenance.get("mode")
    _check(mode in ("saved_report_replay", "local_static_scan", "invalid_input"))
    if expected_mode is not None and mode != "invalid_input":
        _check(
            mode == {"evaluate": "saved_report_replay", "scan": "local_static_scan"}[expected_mode]
        )
    _check(type(sarif) is dict and sarif.get("version") == "2.1.0")
    runs = sarif.get("runs")
    _check(type(runs) is list and len(runs) == 1 and type(runs[0]) is dict)
    _check(
        type(runs[0].get("results")) is list and len(runs[0]["results"]) == len(report["findings"])
    )
    valid = report["input_valid"] and report["scan_status"] == "SUCCESS"
    if code == 3:
        _check(not valid and report["is_clean"] is False)
        return
    _check(valid and report["source_details_included"] is True and mode != "invalid_input")
    _check(_digest(report["policy_digest"]) and not report["conflicting_ids"])
    rows = report["findings"]
    clean = not rows
    _check(
        report["scan_is_clean"] == clean and report["is_clean"] == (clean and expected == "PASS")
    )
    source_owners = []
    decisions = []
    for index, row in enumerate(rows):
        _check(type(row) is dict and type(row.get("position")) is int and row["position"] == index)
        _check(row.get("decision") in _RANK and type(row.get("source")) is dict)
        _check(
            type(row.get("finding_id")) is str
            and re.fullmatch(r"v1:[0-9a-f]{64}", row["finding_id"])
        )
        scanner = row["source"].get("scanner")
        _check(scanner in _SCANNERS)
        source_owners.append(scanner)
        decisions.append(row["decision"])
    _check(max(decisions, key=_RANK.__getitem__, default="PASS") == expected)
    scans = report["scans"]
    _check(len(scans) == 4 and all(type(scan) is dict for scan in scans))
    _check({scan.get("scanner") for scan in scans} == _SCANNERS)
    observed = {}
    covered = set()
    for scan in scans:
        _check(scan.get("status") == "SUCCESS" and scan.get("diagnostic") is None)
        _check(
            type(scan.get("version")) is str
            and re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}", scan["version"])
        )
        _check(type(scan.get("exit_code")) is int)
        indexes = scan.get("finding_indexes")
        _check(
            type(indexes) is list
            and type(scan.get("finding_count")) is int
            and scan["finding_count"] == len(indexes)
        )
        for index in indexes:
            _check(
                type(index) is int
                and 0 <= index < len(rows)
                and source_owners[index] == scan["scanner"]
            )
            covered.add(index)
        observed[scan["scanner"]] = (scan["version"], scan["exit_code"])
    _check(covered == set(range(len(rows))))
    if mode == "saved_report_replay":
        _check(provenance.get("source_execution_verified") is False)
        records = provenance.get("reports")
        _check(
            type(records) is list and len(records) == 4 and all(type(r) is dict for r in records)
        )
        _check({r.get("scanner") for r in records} == _SCANNERS)
        for record in records:
            _check(
                _digest(record.get("sha256"))
                and type(record.get("exit_code")) is int
                and (record.get("version"), record["exit_code"]) == observed[record["scanner"]]
            )
    else:
        execution = provenance.get("execution")
        _check(
            type(execution) is dict
            and _digest(execution.get("snapshot_sha256"))
            and _digest(execution.get("rules_sha256"))
            and _digest(execution.get("gitleaks_config_sha256"))
            and type(execution.get("osv_network")) is bool
        )
        records = execution.get("scanners")
        _check(
            type(records) is list and len(records) == 4 and all(type(r) is dict for r in records)
        )
        _check({r.get("scanner") for r in records} == _SCANNERS)
        for row in records:
            _check(
                row.get("version_verified") is True
                and row.get("status") == "SUCCESS"
                and type(row.get("target_count")) is int
                and row["target_count"] > 0
                and type(row.get("exit_code")) is int
                and (row.get("expected_version"), row["exit_code"]) == observed[row["scanner"]]
            )


def verified_report(directory, code, expected_mode=None):
    """Reject incomplete, altered or contradictory published artefacts."""
    if type(code) is not int or code not in (0, 1, 2, 3):
        return "BLOCK", 3, False
    try:
        marker = _read_json(directory / "complete.json", 16 * 1024)
        if (
            type(marker) is not dict
            or set(marker) != {"schema_version", "decision", "files"}
            or type(marker.get("schema_version")) is not int
            or marker["schema_version"] != 1
            or type(marker.get("files")) is not dict
            or set(marker["files"])
            != {
                "decision.json",
                "report.txt",
                "report.html",
                "report.sarif",
                "summary.md",
                "provenance.json",
            }
        ):
            raise ValueError
        for filename, digest in marker["files"].items():
            if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise ValueError
            path = directory / filename
            if hashlib.sha256(_read_file(path, 64 * 1024 * 1024)).hexdigest() != digest:
                raise ValueError
        report = _read_json(directory / "decision.json", 64 * 1024 * 1024)
        provenance = _read_json(directory / "provenance.json", 64 * 1024 * 1024)
        sarif = _read_json(directory / "report.sarif", 64 * 1024 * 1024)
        expected = {0: "PASS", 1: "WARN", 2: "BLOCK", 3: "BLOCK"}[code]
        _validate_decision(report, provenance, sarif, code, expected_mode)
        _check(marker["decision"] == expected)
        _check(
            _read_file(directory / "report.txt", 64 * 1024 * 1024).startswith(
                b"OpenSecGate security gate report"
            )
        )
        _check(
            _read_file(directory / "report.html", 64 * 1024 * 1024).startswith(b"<!doctype html>")
        )
        _check(_read_file(directory / "summary.md", 1024 * 1024).startswith(b"## OpenSecGate"))
        return expected, code, True
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return "BLOCK", 3, False


def run():
    env = os.environ
    mode = env.get("OSG_MODE")
    action = Path(env["ACTION_PATH"]).resolve(strict=True)
    temp = Path(tempfile.mkdtemp(prefix="opensecgate-", dir=env["RUNNER_TEMP"]))
    reports = temp / "reports"
    decision, code, verified = "BLOCK", 3, False
    try:
        args = [
            sys.executable,
            "-I",
            "-m",
            "opensecgate",
            mode,
            "--policy",
            str(action / "policy.yml"),
            "--output",
            str(reports),
        ]
        if env.get("OSG_CONTEXT"):
            args.extend(["--context", env["OSG_CONTEXT"]])
        if env.get("OSG_CONTEXT_CACHE"):
            args.extend(["--context-cache", env["OSG_CONTEXT_CACHE"]])
        if mode == "evaluate" and env.get("OSG_BUNDLE"):
            args.extend(["--bundle", env["OSG_BUNDLE"]])
        elif mode == "scan" and env.get("OSG_AUTHORISED") == "true":
            if not env.get("OSG_SEMGREP_RULES") or not env.get("OSG_GITLEAKS_CONFIG"):
                raise ValueError
            args.extend(
                [
                    "--authorised",
                    "--project",
                    str(_project(env.get("OSG_PROJECT", "."))),
                    "--tools",
                    str(action / ".scanner-tools"),
                    "--pins",
                    str(action / "config" / "scanner-versions.json"),
                    "--semgrep-rules",
                    env["OSG_SEMGREP_RULES"],
                    "--gitleaks-config",
                    env["OSG_GITLEAKS_CONFIG"],
                    "--timeout",
                    env.get("OSG_TIMEOUT", "120"),
                ]
            )
            network = env.get("OSG_ALLOW_OSV_NETWORK", "false")
            if network not in ("true", "false"):
                raise ValueError
            if network == "true":
                args.append("--allow-osv-network")
            if env.get("OSG_AS_OF"):
                args.extend(["--as-of", env["OSG_AS_OF"]])
        else:
            raise ValueError
        # The installed CLI is executed through the interpreter, not a project script.
        process = subprocess.run(args, check=False, timeout=1800)
        decision, code, verified = verified_report(reports, process.returncode, mode)
    except (OSError, ValueError, subprocess.SubprocessError, TypeError):
        pass
    # Only fixed enumerations and a generated local path are written to GITHUB_OUTPUT.
    # Report Markdown contains fixed review text; no raw scanner output is appended.
    summary = Path(env["GITHUB_STEP_SUMMARY"])
    with summary.open("a", encoding="utf-8") as stream:
        stream.write(
            f"## OpenSecGate ({'live static scan' if mode == 'scan' else 'saved replay'})\n"
        )
        stream.write(f"Outcome: **{decision}** (exit {code}).\n\n")
        if verified:
            # Do not transfer even hash-matching free text into GitHub's summary.
            # The local detailed Markdown remains available in verified artifacts.
            report = _read_json(reports / "decision.json", 64 * 1024 * 1024)
            state = report.get("scan_status")
            safe_state = state if state in ("SUCCESS", "PARTIAL", "FAILED") else "Unknown"
            stream.write(f"Scanner evidence: **{safe_state}**. ")
            stream.write(f"Evaluated findings: {len(report['findings'])}.\n\n")
            stream.write("Detailed explanations are in the local verified reports. ")
            stream.write("A saved replay does not prove live scanner execution.\n")
    with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"decision={decision}\nexit_code={code}\n")
        stream.write(f"mode={mode if mode in ('scan', 'evaluate') else 'invalid'}\n")
        if verified:
            stream.write(f"reports={reports}\n")
    # The next composite step enforces the result so these outputs can be retained.
    print(f"OpenSecGate {decision} (exit {code})")


if __name__ == "__main__":
    run()
