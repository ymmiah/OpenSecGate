# Optional GitHub publication

OpenSecGate's original assessment requires the GitHub Security tab and a PR
comment. These are now explicit, independent publication options; the policy
engine and current scanner findings stay unchanged. The default remains local
reports and a job summary, with **no write or external upload**.

## Trust boundary

Use a reviewed immutable OpenSecGate commit in a trusted caller workflow. Use
a public synthetic consumer for acceptance, not a real customer repository.
The publishing job must only run on trusted same-repository PRs or branch
pushes. Never use pull_request_target or workflow_run to execute or consume
untrusted PR code. Do not give publication permissions to fork analysis jobs.
A collaborator with write access to the caller workflow is part of this trust
boundary; a compromised runner is not protected by local hash checks.

The optional Action step refuses to publish unless publication-approved is
true, mode is scan, authorised is true, project is '.', server is GitHub.com,
and the event is a same-repository open PR (not a fork) or non-deleted branch
push. Saved replay, subfolder scans, unsupported events and forks cannot
publish. The only remote address is api.github.com; redirects are refused,
API failures are not blindly retried, and no token, API response body or target
source code is logged.

The producer's completed report hashes are verified. Before successful-scan
publication, the native snapshot SHA-256 is independently recomputed from the
exact Git commit's bounded, tracked blob bytes and must match the scan
provenance. This also rejects dirty/extra/missing scanned bytes; comparing
HEAD alone would not suffice. Each publishable file and verified line must
belong to that exact commit. The PR merge ref and head SHA, or branch ref and
commit SHA, are checked again with GitHub before writes. If the scan is
incomplete or the SARIF location cannot be established, never upload a
misleading empty results set.

The Security-tab projection is deliberately smaller than report.sarif:
non-secret code, dependency and workflow findings only, committed path,
verified line if available, safe fixed category text, reported CVE/GHSA/PYSEC
identifiers in recognised formats, fixed gate decision, original severity and
score. Never include secret findings (even redacted match spans, rule names
or file locations), snippets, raw scanner messages, arbitrary advisory text
or token-like labels. File-level dependency locations do not invent a line.
A stable hashed scanner-rule identity and finding fingerprint are retained;
GitHub deduplication across moved lines must be verified in hosted acceptance.
An empty, successful non-secret projection is permissible; this does not
mean a secret-only report is clean. The PR comment explicitly says this.

A single marker identifies the bot's PR comment. Only a comment authored by
github-actions[bot] with the exact marker can be updated. Human comments are
never edited; multiple matching bot comments or unbounded pagination fail safe.
The comment contains only fixed decision/status text, aggregate counts and the
verified commit SHA. A BLOCK or operational failure stays a BLOCK. Publication
status is reported separately; write or processing failures fail the optional
step without changing the gate decision, and the gate enforcement runs anyway.
A partial write is reported explicitly rather than retried automatically.

## Minimal caller permissions

Use the Action input publication-token: github.token only for trusted reviewed
workflows. Enable security-events: write only if SARIF publication is requested;
pull-requests: write only if PR comment is requested. contents: read is needed
for checkout. A public GitHub.com repository supports code scanning uploads;
do not enable paid private-repository features. See GitHub's official
documentation:

- https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file
- https://docs.github.com/en/rest/issues/comments
- https://docs.github.com/en/actions/reference/security/secure-use

The action itself never grants permissions. The caller must explicitly opt in:
publication-approved: 'true', publish-sarif: 'true', publish-pr-comment: 'true'.
See docs/examples/consumer-workflow.yml for a marked, inert test workflow template.
The placeholder Action SHA MUST be replaced by the actual reviewed publication
candidate before it runs. Do not put production scan rules in untrusted checkout
files. The sample writes only synthetic test rules outside the scanned repo.
The sample explicitly opts into OSV package-identity queries for its test-only
dependencies. For real projects use a verified offline cache or a separately
approved online query, never upload private project data by default.

## Acceptance sequence

1. Use a separate owner-approved synthetic public repository with no secrets,
   no deployed app, exact pinned dependency files and no target execution.
2. Run the reviewed Action by immutable SHA; verify PASS/WARN/BLOCK and actual
   scanner statuses. Online-only test advisory data may change; retain actual
   results and don't manufacture a clean control.
3. Verify the code-scanning ingest processing status and actual Security-tab
   alerts, with source location. Verify one bot comment on the same-repo PR.
4. Rerun the same PR to check update (not duplication), then correct the inert
   test fixture and retest; verify stale, fork and incomplete cases never write
   or close previous alerts. Record labelled screenshots and real run URLs.
5. Keep HTML, SARIF, JSON and audit logs in approved storage. Synthetic-only
   acceptance artifacts may be uploaded to the test repository, but do not
   automatically upload full real-project reports or secret information.

Local rehearsals use real scanner runs with a fake GitHub transport; they
cannot establish live permissions, ingestion, UI alerts or a real PR comment.
A separate live consumer proof remains a release gate.

