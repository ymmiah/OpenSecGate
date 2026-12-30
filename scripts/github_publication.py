"""Opt-in GitHub publication of a verified, revision-bound native scan.

Never a second gate decision. No raw scanner output, secret findings, target
code execution, cross-repository writes, fork publication or automatic retries.
"""
import base64
import gzip
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

_API = "https://api.github.com"
_MARKER = "<!-- opensecgate:publication-v1 -->"
_SHA = re.compile(r"[0-9a-f]{40}")
_ID = re.compile(r"v1:[0-9a-f]{64}")
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,160}")
_DECISIONS = {"PASS", "WARN", "BLOCK"}
_SCANNERS = {"code": "semgrep", "dependency": "osv-scanner", "workflow": "zizmor"}
_LEVELS = {"PASS": "note", "WARN": "warning", "BLOCK": "error"}
_SEVERITY = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}
_MAX_FILES = 256
_MAX_FILE = 1_000_000
_MAX_TOTAL = 16_000_000
_MAX_REPORT = 64 * 1024 * 1024


class PublicationError(ValueError):
    """Fixed error labels only; never print a server response or token."""


def require(value):
    if not value:
        raise PublicationError("Publication evidence was missing, inconsistent or out of scope.")


def safe_repo(value):
    return (
        isinstance(value, str)
        and len(value.split("/")) == 2
        and all(_SEGMENT.fullmatch(p) and p not in {".", ".."} for p in value.split("/"))
    )


def safe_path(value):
    return (
        isinstance(value, str) and 0 < len(value) <= 512
        and all(_SEGMENT.fullmatch(p) and p not in {".", "..", ".git"}
                for p in value.split("/"))
    )


@dataclass(frozen=True)
class Destination:
    repository: str
    ref: str
    sha: str
    pr: int | None = None
    head_sha: str | None = None


def destination(env, event):
    """Only GitHub.com native, explicitly authorised, same-repository events."""
    if (
        env.get("OSG_PUBLICATION_APPROVED") != "true"
        or env.get("OSG_MODE") != "scan"
        or env.get("OSG_AUTHORISED") != "true"
        or env.get("OSG_PROJECT") != "."
        or env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_SERVER_URL") != "https://github.com"
        or env.get("GITHUB_API_URL") != _API
    ):
        return None
    repo, ref, sha = (env.get(key, "") for key in
                      ("GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA"))
    require(safe_repo(repo) and _SHA.fullmatch(sha) and type(event) is dict)
    require(event.get("repository", {}).get("full_name") == repo)
    if env.get("GITHUB_EVENT_NAME") == "pull_request":
        pr = event.get("pull_request", {})
        head, base = pr.get("head", {}), pr.get("base", {})
        # Forks, cross-repository PRs, and closed/stale event shapes never write.
        if (
            head.get("repo", {}).get("full_name") != repo
            or base.get("repo", {}).get("full_name") != repo
            or head.get("repo", {}).get("fork") is not False
            or pr.get("state") != "open"
        ):
            return None
        number = event.get("number")
        require(type(number) is int and 0 < number < 2**63)
        require(ref == f"refs/pull/{number}/merge" and _SHA.fullmatch(head.get("sha", "")))
        return Destination(repo, ref, sha, number, head["sha"])
    if env.get("GITHUB_EVENT_NAME") == "push":
        require(
            ref.startswith("refs/heads/")
            and safe_path(ref.removeprefix("refs/heads/"))
            and event.get("ref") == ref and event.get("after") == sha
            and event.get("deleted") is False
        )
        return Destination(repo, ref, sha)
    return None


def _git(workspace, *args, limit):
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0"}
    # Reject environment-controlled Git directory/object redirection.
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR",
                 "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_NAMESPACE"):
        env.pop(name, None)
    run = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(workspace), *args],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=False, timeout=15,
    )
    require(run.returncode == 0 and len(run.stdout) <= limit)
    return run.stdout


def commit_snapshot(workspace, sha):
    """Compute the runner snapshot digest from the immutable committed Git blobs."""
    require(_SHA.fullmatch(sha))
    workspace = workspace.resolve(strict=True)
    top = Path(os.fsdecode(_git(workspace, "rev-parse", "--show-toplevel",
                                limit=4096).strip())).resolve(strict=True)
    require(top == workspace)
    require(_git(workspace, "rev-parse", "HEAD", limit=128).strip().decode() == sha)
    tree = _git(workspace, "ls-tree", "-r", "-z", "-l", sha, limit=1024 * 1024)
    entries = tree.split(b"\0")
    require(entries[-1] == b"" and 0 < len(entries) - 1 <= _MAX_FILES)
    rows, sizes, line_counts = [], 0, {}
    for entry in entries[:-1]:
        fields, raw_path = entry.split(b"\t", 1)
        mode, kind, oid, size = fields.decode("ascii").split()
        path = raw_path.decode("ascii")
        require(mode in {"100644", "100755"} and kind == "blob" and _SHA.fullmatch(oid))
        require(safe_path(path) and path not in line_counts and size.isdecimal())
        count = int(size)
        sizes += count
        require(count <= _MAX_FILE and sizes <= _MAX_TOTAL)
        data = _git(workspace, "cat-file", "blob", oid, limit=count)
        require(len(data) == count and b"\0" not in data)
        text = data.decode("utf-8")
        rows.append((path, hashlib.sha256(data).hexdigest()))
        line_counts[path] = len(text.splitlines())
    digest = hashlib.sha256(json.dumps(sorted(rows), separators=(",", ":")).encode()).hexdigest()
    return digest, line_counts


def corroborate_local_reports(report, provenance, sarif):
    """Check position, source and anchor pairing before making a remote projection."""
    rows = report["findings"]
    require(provenance["execution"]["source_anchors"] == [row["native_anchor"] for row in rows])
    results = sarif["runs"][0]["results"]
    require(len(results) == len(rows))
    for row, result in zip(rows, results, strict=True):
        source, props = row["source"], result["properties"]
        require(
            props["findingId"] == row["finding_id"]
            and props["position"] == row["position"]
            and props["category"] == row["category"]
            and props["scanner"] == source["scanner"]
            and props["gateDecision"] == row["decision"]
            and props["scannerSeverity"] == row["severity"]
            and props["policyScore"] == row["score"]
            and props.get("nativeAnchor") == row["native_anchor"]
            and result["ruleId"] == f"{source['scanner']}:{source['rule_id']}"
        )
        if source["file_path"] is not None:
            locations = result["locations"]
            require(len(locations) == 1)
            physical = locations[0]["physicalLocation"]
            require(physical["artifactLocation"]["uri"] == quote(source["file_path"], safe="/-._~"))
            if source["line_number"] is not None:
                require(physical["region"]["startLine"] == source["line_number"])
        else:
            require("locations" not in result)


def publication_sarif(report, files):
    """Minimal remote projection: no secret rows, raw messages, snippets or metadata."""
    require(report["input_valid"] is True and report["scan_status"] == "SUCCESS")
    require(report["source_details_included"] is True and len(report["findings"]) <= 5000)
    rules, results = {}, []
    for row in report["findings"]:
        category = row["category"]
        if category == "secret":
            # Even rule, location, and redacted match spans stay in the local report.
            continue
        source, anchor = row["source"], row.get("native_anchor")
        require(_SCANNERS.get(category) == source["scanner"] and category in _SCANNERS)
        path = source["file_path"]
        require(safe_path(path) and path in files and _ID.fullmatch(row["finding_id"]))
        require(anchor and anchor.get("finding_id") == row["finding_id"]
                and anchor.get("state") in {"SNAPSHOT_FILE_PRESENT", "SNAPSHOT_LINE_BOUNDS_VERIFIED",
                    "EXACT_REQUIREMENTS_PIN_VERIFIED", "LOCKFILE_PACKAGE_VERIFIED",
                    "MUTABLE_ACTION_REFERENCE_OBSERVED"})
        decision, severity, score = row["decision"], row["severity"], row["score"]
        require(decision in _DECISIONS and severity in _SEVERITY
                and type(score) is int and 0 <= score <= 100)
        require(isinstance(source["rule_id"], str) and len(source["rule_id"]) <= 512)
        # Rule identity is stable without copying arbitrary rule labels into GitHub.
        rule_text = source["scanner"] + ":" + source["rule_id"]
        rule_id = f"opensecgate:{source['scanner']}:{hashlib.sha256(rule_text.encode()).hexdigest()[:32]}"
        label = {"code": "Reported code finding", "dependency": "Reported dependency advisory",
                 "workflow": "Reported workflow finding"}[category]
        ids = source["vulnerability_ids"]
        require(type(ids) is list and len(ids) <= 100 and all(type(v) is str for v in ids))
        cves = sorted({v for v in ids if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", v)})
        advisories = sorted({v for v in ids if re.fullmatch(
            r"(?:GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-"
            r"[23456789cfghjmpqrvwx]{4}|PYSEC-[0-9]{4}-[0-9]{1,12})", v)})
        visible = cves or advisories
        if visible:
            label += ": " + ", ".join(visible)
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": label}})
        location = {"artifactLocation": {"uri": path}}
        line = anchor.get("line_number")
        if line is not None:
            require(type(line) is int and 1 <= line <= files[path])
            location["region"] = {"startLine": line}
        # Missing line stays as a file-level location. No source text is uploaded.
        result = {
            "ruleId": rule_id, "level": _LEVELS[decision],
            "message": {"text": f"{label}. Scanner severity {severity}; "
                        f"OpenSecGate {decision} ({score}/100). See local report for evidence."},
            "locations": [{"physicalLocation": location}],
            "partialFingerprints": {"opensecgateFinding/v1": row["finding_id"].split(":")[1]},
        }
        results.append(result)
    order = sorted(rules)
    indexes = {rule_id: i for i, rule_id in enumerate(order)}
    for result in results:
        result["ruleIndex"] = indexes[result["ruleId"]]
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "OpenSecGate",
                      "rules": [rules[key] for key in order]}},
                      "automationDetails": {"id": "opensecgate/non-secret-v1/"},
                      "results": results}]}


def comment_body(report, code, dest, sarif_state):
    """Only fixed status, numbers, verified commit; no finding paths or messages."""
    require(type(code) is int and code in (0, 1, 2, 3))
    require(sarif_state in {"published", "not requested", "withheld", "failed"})
    outcome = {0: "PASS", 1: "WARN", 2: "BLOCK", 3: "BLOCK (operational)"}[code]
    if code == 3:
        details = "Scanner evidence incomplete or not verified. Review the job log; no clean result."
    else:
        counts = Counter(row["decision"] for row in report["findings"])
        require(set(counts) <= _DECISIONS)
        details = (f"Evaluated findings: {len(report['findings'])} "
                   f"(BLOCK {counts['BLOCK']}, WARN {counts['WARN']}, PASS {counts['PASS']}).")
    return (f"{_MARKER}\n## OpenSecGate\n\n**{outcome}** ? commit '{dest.sha}'.\n\n"
            f"{details}\n\nSecurity-tab publication: {sarif_state}. "
            "Only non-secret findings are eligible; credential findings remain local. "
            "Review the verified local report and CI job summary for details.\n")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PublicationError("GitHub API redirect refused.")


class GitHubAPI:
    def __init__(self, token):
        require(isinstance(token, str) and 0 < len(token) <= 4096
                and all(32 < ord(c) < 127 for c in token))
        self.token = token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(self, method, path, data=None):
        # Every path is constructed by the caller from validated repo/IDs.
        require(path.startswith("/repos/") and method in {"GET", "POST", "PATCH"})
        payload = None if data is None else json.dumps(data, separators=(",", ":")).encode()
        req = Request(_API + path, data=payload, method=method,
                      headers={"Authorization": "Bearer " + self.token,
                               "Accept": "application/vnd.github+json",
                               "Content-Type": "application/json",
                               "X-GitHub-Api-Version": "2026-03-10",
                               "User-Agent": "OpenSecGate"})
        try:
            with self.opener.open(req, timeout=20) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                require(len(raw) <= 2 * 1024 * 1024)
                return json.loads(raw)
        except (URLError, OSError, ValueError):
            raise PublicationError("GitHub API request failed; not retried.") from None


def current_pr(api, dest):
    row = api.call("GET", f"/repos/{dest.repository}/pulls/{dest.pr}")
    require(row.get("state") == "open"
            and row.get("number") == dest.pr
            and row["head"]["repo"]["full_name"] == dest.repository
            and row["base"]["repo"]["full_name"] == dest.repository
            and row["head"]["sha"] == dest.head_sha
            and row.get("merge_commit_sha") == dest.sha)


def upsert_comment(api, dest, body):
    require(dest.pr is not None)
    current_pr(api, dest)
    base = f"/repos/{dest.repository}/issues/{dest.pr}/comments"
    matches = []
    for page in range(1, 11):
        rows = api.call("GET", f"{base}?per_page=100&page={page}")
        require(type(rows) is list and len(rows) <= 100)
        for row in rows:
            user = row.get("user", {})
            text = row.get("body")
            if (user.get("login") == "github-actions[bot]" and user.get("type") == "Bot"
                    and isinstance(text, str) and text.startswith(_MARKER + "\n")):
                require(type(row["id"]) is int and 0 < row["id"] < 2**63)
                matches.append(row["id"])
        if len(rows) < 100:
            break
    else:
        raise PublicationError("Comment lookup exceeded its bounded scope.")
    require(len(matches) <= 1)
    current_pr(api, dest)
    if matches:
        api.call("PATCH", f"/repos/{dest.repository}/issues/comments/{matches[0]}",
                 {"body": body})
    else:
        api.call("POST", base, {"body": body})


def upload_sarif(api, dest, sarif, *, sleep=time.sleep):
    if dest.pr:
        current_pr(api, dest)
    else:
        ref = dest.ref.removeprefix("refs/")
        current = api.call("GET", f"/repos/{dest.repository}/git/ref/{ref}")
        require(current.get("ref") == dest.ref and current["object"]["sha"] == dest.sha)
    raw = json.dumps(sarif, separators=(",", ":")).encode()
    compressed = gzip.compress(raw, mtime=0)
    require(len(compressed) <= 8 * 1024 * 1024)
    base = f"/repos/{dest.repository}/code-scanning/sarifs"
    uploaded = api.call("POST", base,
                        {"commit_sha": dest.sha, "ref": dest.ref,
                         "sarif": base64.b64encode(compressed).decode("ascii")})
    identifier = uploaded.get("id")
    require(type(identifier) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier))
    for _ in range(12):
        status = api.call("GET", f"{base}/{identifier}").get("processing_status")
        if status == "complete":
            return
        require(status == "pending")
        sleep(5)
    raise PublicationError("GitHub SARIF processing not confirmed within the time limit.")


def _verifier():
    spec = importlib.util.spec_from_file_location(
        "opensecgate_action_verifier", Path(__file__).resolve().with_name("action_entry.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(env, api_factory=GitHubAPI):
    """Return fixed publication state, separate from the actual gate's exit code."""
    sarif_requested = env.get("OSG_PUBLISH_SARIF") == "true"
    comment_requested = env.get("OSG_PUBLISH_COMMENT") == "true"
    if not sarif_requested and not comment_requested:
        return "not-requested"
    verifier = _verifier()
    try:
        dest = destination(env, verifier._read_json(Path(env["GITHUB_EVENT_PATH"]), 2 * 1024 * 1024))
        if dest is None:
            return "skipped-ineligible"
        if not sarif_requested and dest.pr is None:
            return "skipped-ineligible"
        code_text = env.get("OSG_GATE_EXIT")
        require(code_text in {"0", "1", "2", "3"})
        code = int(code_text)
        report = None
        if code != 3:
            temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
            directory = Path(env["OSG_REPORTS"]).resolve(strict=True)
            require(directory.is_relative_to(temp) and directory != temp)
            decision, verified_code, verified = verifier.verified_report(directory, code, "scan")
            require(verified and verified_code == code and decision in _DECISIONS)
            report = verifier._read_json(directory / "decision.json", _MAX_REPORT)
            provenance = verifier._read_json(directory / "provenance.json", _MAX_REPORT)
            require(provenance["mode"] == "local_static_scan")
            digest, files = commit_snapshot(Path(env["GITHUB_WORKSPACE"]), dest.sha)
            execution = provenance["execution"]
            require(execution["snapshot_sha256"] == digest
                    and execution["file_count"] == len(files)
                    and execution["git_metadata_excluded"] is True)
            original_sarif = verifier._read_json(directory / "report.sarif", _MAX_REPORT)
            corroborate_local_reports(report, provenance, original_sarif)
            sarif = publication_sarif(report, files) if sarif_requested else None
        else:
            # Never publish incomplete SARIF (which could clear previously open alerts).
            sarif = None
        api = api_factory(env.get("OSG_PUBLICATION_TOKEN", ""))
        sarif_state = "withheld" if sarif_requested else "not requested"
        failure = False
        if sarif_requested and sarif is not None:
            try:
                upload_sarif(api, dest, sarif)
                sarif_state = "published"
            except (PublicationError, KeyError, TypeError, AttributeError):
                sarif_state = "failed"
                failure = True
        if comment_requested and dest.pr is not None:
            try:
                upsert_comment(api, dest, comment_body(report, code, dest, sarif_state))
            except (PublicationError, KeyError, TypeError, AttributeError):
                return "sarif-published-comment-failed" if sarif_state == "published" else "failed"
            if failure:
                return "sarif-failed-comment-published"
        if failure:
            return "failed"
        return "withheld-incomplete" if sarif_requested and sarif is None else "published"
    except (PublicationError, OSError, KeyError, ValueError, TypeError, AttributeError,
            subprocess.SubprocessError, RecursionError, UnicodeError):
        return "failed"


def main():
    state = run(os.environ)
    # Fixed enums only; never log API payloads, paths, HTTP responses or credentials.
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"publication-status={state}\n")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
        stream.write(f"\nGitHub publication: **{state}**. Gate decision unchanged.\n")
    print(f"OpenSecGate GitHub publication: {state}")
    return 1 if "failed" in state else 0


if __name__ == "__main__":
    sys.exit(main())

