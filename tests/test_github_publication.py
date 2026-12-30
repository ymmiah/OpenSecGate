"""Exercise publication guards and API contract with a fake transport only."""
import base64
import gzip
import hashlib
import json
import runpy
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / "scripts" / "github_publication.py"))
DEST = P["Destination"]
ERROR = P["PublicationError"]
SHA = "a" * 40
HEAD = "b" * 40
REPO = "example/consumer"
MARKER = "<!-- opensecgate:publication-v1 -->"


def event(*, fork=False):
    return {
        "repository": {"full_name": REPO}, "number": 7,
        "pull_request": {"number": 7, "state": "open", "merge_commit_sha": SHA,
                         "head": {"sha": HEAD, "repo": {
                             "full_name": "other/consumer" if fork else REPO, "fork": fork}},
                         "base": {"repo": {"full_name": REPO}}},
    }


def env():
    return {"OSG_PUBLICATION_APPROVED": "true", "OSG_MODE": "scan", "OSG_AUTHORISED": "true",
            "OSG_PROJECT": ".", "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_API_URL": "https://api.github.com", "GITHUB_REPOSITORY": REPO,
            "GITHUB_REF": "refs/pull/7/merge", "GITHUB_SHA": SHA, "GITHUB_EVENT_NAME": "pull_request",
            "OSG_PUBLISH_SARIF": "true", "OSG_PUBLISH_COMMENT": "true",
            "OSG_PUBLICATION_TOKEN": "inert-token", "OSG_GATE_EXIT": "3"}


def row(category="dependency", path="requirements.txt", line=1):
    return {"category": category, "finding_id": "v1:" + "c" * 64, "decision": "BLOCK",
            "severity": "HIGH", "score": 70,
            "source": {"scanner": {"dependency": "osv-scanner", "secret": "gitleaks"}[category],
                       "rule_id": "DO_NOT_PUBLISH_RULE_TEXT", "file_path": path,
                       "vulnerability_ids": ["CVE-2018-18074", "untrusted-identifier"],
                       "message": "DO_NOT_PUBLISH_RAW_MESSAGE"},
            "native_anchor": {"finding_id": "v1:" + "c"*64, "state": "EXACT_REQUIREMENTS_PIN_VERIFIED",
                              "line_number": line, "secret_source": {"value": "DO_NOT_PUBLISH_SECRET"}}}


def report(*rows):
    return {"input_valid": True, "scan_status": "SUCCESS", "source_details_included": True,
            "findings": list(rows)}


class API:
    def __init__(self, comments=(), *, stale=False, status="complete"):
        self.comments = list(comments)
        self.calls = []
        self.stale = stale
        self.status = status

    def call(self, method, path, data=None):
        self.calls.append((method, path, data))
        if "/pulls/7" in path:
            pr = event()["pull_request"]
            if self.stale:
                pr["head"]["sha"] = "e" * 40
            return pr
        if "/git/ref/" in path:
            return {"ref": "refs/heads/main", "object": {"sha": HEAD if self.stale else SHA}}
        if method == "GET" and "/issues/7/comments?" in path:
            return self.comments
        if method == "POST" and path.endswith("/code-scanning/sarifs"):
            return {"id": "synthetic-id"}
        if method == "GET" and path.endswith("/sarifs/synthetic-id"):
            return {"processing_status": self.status}
        return {"id": 123}


@pytest.mark.parametrize(("key", "value"), [
    ("OSG_PUBLICATION_APPROVED", "false"), ("OSG_MODE", "evaluate"),
    ("OSG_AUTHORISED", "false"), ("OSG_PROJECT", "subdir"),
    ("GITHUB_EVENT_NAME", "pull_request_target"), ("GITHUB_API_URL", "https://wrong.example"),
    ("GITHUB_ACTIONS", "false"), ("GITHUB_EVENT_NAME", "workflow_run"),
])
def test_ineligible_never_selects_destination(key, value):
    e = env()
    e[key] = value
    assert P["destination"](e, event()) is None


def test_fork_and_mismatched_commit_ref():
    assert P["destination"](env(), event(fork=True)) is None
    e = env()
    e["GITHUB_REF"] = "refs/pull/8/merge"
    with pytest.raises(ERROR):
        P["destination"](e, event())


def test_remote_projection_is_minimal_and_no_secret_details():
    sarif = P["publication_sarif"](report(row(), row("secret", "credential.txt")),
                                  {"requirements.txt": 3})
    result, = sarif["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert result["level"] == "error"
    text = json.dumps(sarif)
    assert "CVE-2018-18074" in text
    assert "credential.txt" not in text and "DO_NOT_PUBLISH" not in text
    assert "untrusted-identifier" not in text
    assert sarif == P["publication_sarif"](report(row(), row("secret")), {"requirements.txt": 3})


def test_file_level_not_invented():
    sarif = P["publication_sarif"](report(row(line=None)), {"requirements.txt": 3})
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert "region" not in location


@pytest.mark.parametrize("path", ["../bad.py", "/etc/passwd", "a/../b", "https://evil.example/x"])
def test_paths_must_be_committed_and_safe(path):
    with pytest.raises(ERROR):
        P["publication_sarif"](report(row(path=path)), {path: 3})


def test_out_of_range_or_missing_anchor_withholds_all():
    with pytest.raises(ERROR):
        P["publication_sarif"](report(row(line=4)), {"requirements.txt": 3})
    item = row()
    item["native_anchor"] = None
    with pytest.raises(ERROR):
        P["publication_sarif"](report(item), {"requirements.txt": 3})


def test_commit_tree_digest_matches_runner_algorithm(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args])
    git("init", "-q")
    content = b"example==1.0\n"
    (tmp_path / "requirements.txt").write_bytes(content)
    git("add", "requirements.txt")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
        "-c", "core.autocrlf=false", "commit", "-qm", "Fixture")
    sha = git("rev-parse", "HEAD").strip().decode()
    digest, files = P["commit_snapshot"](tmp_path, sha)
    expected = hashlib.sha256(json.dumps(
        [("requirements.txt", hashlib.sha256(content).hexdigest())],
        separators=(",", ":")).encode()).hexdigest()
    assert digest == expected and files == {"requirements.txt": 1}
    # Reading a different working-tree byte cannot change the committed digest.
    (tmp_path / "requirements.txt").write_text("not committed")
    assert P["commit_snapshot"](tmp_path, sha) == (digest, files)
    with pytest.raises(ERROR):
        P["commit_snapshot"](tmp_path, SHA)


def test_upload_polls_and_carries_exact_ref():
    dest = DEST(REPO, "refs/pull/7/merge", SHA, 7, HEAD)
    api = API()
    sarif = P["publication_sarif"](report(row()), {"requirements.txt": 3})
    P["upload_sarif"](api, dest, sarif, sleep=lambda _: None)
    _, _, data = next(c for c in api.calls if c[0] == "POST")
    assert data["commit_sha"] == SHA and data["ref"] == dest.ref
    assert json.loads(gzip.decompress(base64.b64decode(data["sarif"]))) == sarif
    assert api.calls[-1][0] == "GET"


def test_stale_pr_or_branch_does_not_upload():
    for dest in (DEST(REPO, "refs/pull/7/merge", SHA, 7, HEAD),
                 DEST(REPO, "refs/heads/main", SHA)):
        api = API(stale=True)
        with pytest.raises(ERROR):
            P["upload_sarif"](api, dest, {}, sleep=lambda _: None)
        assert not any(method == "POST" for method, _, _ in api.calls)


def test_upload_failure_is_not_retried():
    api = API(status="failed")
    with pytest.raises(ERROR):
        P["upload_sarif"](api, DEST(REPO, "refs/pull/7/merge", SHA, 7, HEAD), {},
                          sleep=lambda _: None)
    assert sum(c[0] == "POST" for c in api.calls) == 1


def test_upsert_only_own_bot_marker():
    dest = DEST(REPO, "refs/pull/7/merge", SHA, 7, HEAD)
    user = {"id": 5, "body": MARKER + "\nFake", "user": {"login": "other", "type": "User"}}
    bot = {"id": 6, "body": MARKER + "\nOld",
           "user": {"login": "github-actions[bot]", "type": "Bot"}}
    api = API([user, bot])
    body = P["comment_body"](report(row(), row("secret")), 2, dest, "published")
    assert "DO_NOT_PUBLISH" not in body and "BLOCK 2" in body
    assert "**BLOCK**; commit" in body
    P["upsert_comment"](api, dest, body)
    assert api.calls[-1] == ("PATCH", f"/repos/{REPO}/issues/comments/6", {"body": body})
    api = API([user])
    P["upsert_comment"](api, dest, body)
    assert api.calls[-1][0] == "POST"
    api = API([bot, {**bot, "id": 7}])
    with pytest.raises(ERROR):
        P["upsert_comment"](api, dest, body)
    assert not any(method in {"PATCH", "POST"} for method, _, _ in api.calls)


def test_incomplete_scan_withholds_sarif_and_posts_only_fixed_block(tmp_path):
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event()))
    e = env()
    e["GITHUB_EVENT_PATH"] = str(event_path)
    api = API()
    assert P["run"](e, api_factory=lambda _: api) == "withheld-incomplete"
    assert not any("code-scanning" in path for _, path, _ in api.calls)
    assert "BLOCK (operational)" in api.calls[-1][2]["body"]
    assert "no clean result" in api.calls[-1][2]["body"]


def test_fork_replay_and_disabled_never_construct_api(tmp_path):
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event(fork=True)))
    e = env()
    e["GITHUB_EVENT_PATH"] = str(event_path)
    def forbidden(_):
        pytest.fail("Network client constructed for an ineligible event")
    assert P["run"](e, api_factory=forbidden) == "skipped-ineligible"
    e["OSG_MODE"] = "evaluate"
    assert P["run"](e, api_factory=forbidden) == "skipped-ineligible"
    e["OSG_PUBLISH_SARIF"] = e["OSG_PUBLISH_COMMENT"] = "false"
    assert P["run"](e, api_factory=forbidden) == "not-requested"


def test_http_redirect_refused():
    with pytest.raises(ERROR):
        P["NoRedirect"]().redirect_request(None, None, 302, "", {}, "https://other.example")



def test_contradictory_source_and_provenance_rejected():
    item = row()
    item["position"] = 0
    native = {"execution": {"source_anchors": [item["native_anchor"]]}}
    result = {
        "ruleId": "osv-scanner:" + item["source"]["rule_id"],
        "properties": {"findingId": item["finding_id"], "position": 0,
                       "category": "dependency", "scanner": "osv-scanner",
                       "gateDecision": "BLOCK", "scannerSeverity": "HIGH",
                       "policyScore": 70, "nativeAnchor": item["native_anchor"]},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}}}],
    }
    sarif = {"runs": [{"results": [result]}]}
    # The normalised row is file-level in this fixture.
    item["source"]["line_number"] = None
    P["corroborate_local_reports"](report(item), native, sarif)
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "different.txt"
    with pytest.raises(ERROR):
        P["corroborate_local_reports"](report(item), native, sarif)
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "requirements.txt"
    native["execution"]["source_anchors"] = []
    with pytest.raises(ERROR):
        P["corroborate_local_reports"](report(item), native, sarif)

