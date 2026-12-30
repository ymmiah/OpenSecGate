# Deployment publication engineering verification - 30 December 2026

This candidate implements the missing original interim-report GitHub
Security-tab and PR-comment output requirements as opt-in publication.
The local HTML main fix list explains the existing weighted decision and
fixed safety/uncertainty rules, preserving original scores and machine outputs.

Local verification (same candidate, actual outputs inspected):
- 1,395 Linux tests; 134 focused Windows tests passed. Ruff passed.
- Real pinned scanner execution in three inert local Git projects in a
  network-disabled container: positive BLOCK (5 findings, four non-secret
  rows eligible for SARIF), clean PASS (zero findings), missing database
  operational BLOCK (no SARIF uploaded).
- Fake GitHub API transport only. The commit-tree digest matched the actual
  scan snapshot. The PR comment was created once and updated once. Altered
  report and different committed revision both refused before transport.
- Report hashes unchanged by the publication operation, secret findings,
  secret paths, credentials, source snippets and raw messages not included
  in remote projection. No result from a replay or external fork was sent.

These are controlled engineering tests, not formal RQ1/RQ2/RQ3 results.
Actual GitHub permissions, Security-tab ingestion/visibility and a real
PR comment require the approved synthetic consumer acceptance workflow.
No public release/merge or evidence publication is implied by this document.

## Subsequent actual hosted acceptance

The corrected candidate bfbcce8e9509c86322dc462ffe831ea68a778820 passed three
workflows; 1,402 tests passed on both Python versions. The synthetic consumer
published six non-secret alerts and one redacted PR comment. The same PR
was corrected and returned PASS/zero findings; the comment updated in place.
The merged synthetic consumer default branch also returned PASS and GitHub
showed zero open and six closed alerts. See docs/V1_RELEASE.md for evidence links.
The licence/version and final presentation changes are separately verified
on the release-candidate revision.
