# Stage 1–4 acceptance review — 29 December 2026

This second review addresses the outstanding items in the development plan
before proceeding to Stage 5. It does not certify vulnerability-detection
accuracy or replace the independent research evaluation.

## Requirement traceability

| Requirement | Evidence | Status |
| --- | --- | --- |
| 1.1.01–1.1.10: environment, package, pinned development dependencies, CI, initial dependency checks and documentation | [Development checklist](DEPLOYMENT_CHECKLIST.md), [PR #18 CI](https://github.com/ymmiah/OpenSecGate/actions/runs/52414574984) on the reviewed baseline | Verified |
| 1.1.11: recurring Dependabot version checks | First Monday: [pip](https://github.com/ymmiah/OpenSecGate/actions/runs/49255608648), [GitHub Actions](https://github.com/ymmiah/OpenSecGate/actions/runs/49255608596); latest Monday: [pip](https://github.com/ymmiah/OpenSecGate/actions/runs/52266725121), [GitHub Actions](https://github.com/ymmiah/OpenSecGate/actions/runs/52266725245) | Verified recurring execution |
| 1.1.12: required merge checks and controlled negative test | Local shared CI positive and negative controls below; live main branch has no active rules | Partial; owner configuration and hosted negative verification outstanding |
| 1.2: normalised findings, identity, schema, safe metadata and error distinction | [Finding schema](FINDING_SCHEMA.md), [core audit](CORE_AUDIT.md), model and integration regression tests | Verified within supported input contract |
| 2.1: pinned scanner readiness and monitoring | [PR #18 scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/52414574998), scheduled runs below | Verified on supported Linux scanner host |
| 2.2–2.6: four adapters, failure handling and combined reporting | [Core audit](CORE_AUDIT.md), [combined scanners](COMBINED_SCANNERS.md) | Verified on saved reports and fresh synthetic scanner inputs |
| 3.01–3.09: six context groups, unknown states, enrichment and replay | [Combined enrichment](COMBINED_ENRICHMENT.md), [core audit](CORE_AUDIT.md); complete replay digest checked across four hash seeds | Verified with development evidence |
| H.01: all first three stages complete | 1.1.12 still open | Partial |
| H.02–H.03: demonstration and integration evidence | [Combined enrichment](COMBINED_ENRICHMENT.md) | Verified |
| 4.01–4.05: policy, explanations, fixed overrides, errors and boundaries | [Decision engine](DECISION_ENGINE.md), [development replay](evidence/stage-4-decision-replay.json), regression and invariant tests | Verified |
| 4.06: review, merge and update records | [PR #18](https://github.com/ymmiah/OpenSecGate/pull/18) | Pending author review and merge |

The first scheduled scanner run on [15 December](https://github.com/ymmiah/OpenSecGate/actions/runs/49478278324)
succeeded. On [21 December](https://github.com/ymmiah/OpenSecGate/actions/runs/50872371596)
the upstream comparison correctly failed: Semgrep 1.190.0 and OSV-Scanner 2.8.0
were newer than the then pinned releases. The reviewed pin update in PR #5
resolved this; the [28 December scheduled run](https://github.com/ymmiah/OpenSecGate/actions/runs/52372889133)
passed. All failures are retained as evidence rather than omitted.

Dependabot reports its jobs as dynamic events. The two 14 December runs
started at 09:34 UTC, ran actual version checks and produced successful jobs;
subsequent Monday runs confirm the recurring pattern. GitHub execution can
be delayed relative to the configured 09:00 time. The logs show a Ruff
update was available on 14 December; they do not imply that every run found
no updates.

## Independent reproducibility check

On the original PR #18 tree `e68edfcf371124609935f99926c6e8b3befb4304`
(remote head `5fffafd69620c18404b9da79295aa5addb358b91`), a fresh Python
3.12.16 run passed all 998 tests, Ruff and dependency consistency. The original
hosted checks passed 998 each on Python 3.11.18 and 3.15.3 and all four scanner
smoke tests. Run both replay scripts with `PYTHONHASHSEED` set to 0, 1, 42
and 314159: each complete JSON record was byte-identical across all four runs.

The Stage 3 historical evidence file records representative contexts, not the
full replay, so its hash is not expected to match the full output. The complete
reviewed output digests are preserved in
[stage-4-acceptance.json](evidence/stage-4-acceptance.json). Two new automated
cases now compare both full canonical replay outputs with these reviewed
digests and the decision output with its stored complete JSON. Deliberate
changes to the development evidence contract require review and regeneration
of the corresponding baseline. The full updated local suite passed **1,000**
tests, with Ruff and both replays passing. No research evaluation fixture was altered.

## Controlled failure test: local development pipeline

A fresh disposable clone of the exact baseline tree ran the shared
`scripts/ci.sh` entry point. It passed all 998 tests and all replay scenarios
(exit 0). The test was then repeated in that clone with one additional,
intentionally failing test and a fresh reports directory. Ruff passed, pytest
reported `1 failed, 998 passed`, the script exited 1 and JUnit recorded exactly
one failure. Neither replay ran after the failure. The temporary clone was
removed. No failing test was introduced into the branch or main.

This proves the shared CI script propagates a failed test. It does **not**
prove GitHub rejects a merge; the branch protection check is separate.

## Remaining repository enforcement

The public GitHub branch and rules APIs showed main at
`4dccee89f706c27dcd4769cd263bbd18db9f3cd5` with protection disabled, no
required status checks and no active rules on 29 December. This must be
corrected before marking 1.1.12 or H.01 complete.

Recommended owner-controlled configuration on
[Settings → Branches](https://github.com/ymmiah/OpenSecGate/settings/branches):

- Target only `main`. Require a pull request before merging, and required
  status checks `Python 3.11.18 checks` and `Python 3.15.3 checks` from
  GitHub Actions. Both are always run for pull requests to main.
- Require the branch to be up to date and apply the restriction to
  administrators without a bypass. Do not require approval by a second
  person unless an eligible independent reviewer has agreed.
- Keep the conditional scanner-readiness workflow as a separate review
  requirement for relevant changes; requiring its path-filtered check on every
  PR can leave unrelated PRs indefinitely pending. See
  [GitHub's troubleshooting guidance](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).
- Verify the saved rule through the branch and rules APIs, and separately
  demonstrate a deliberately failing **disposable** PR is blocked, without
  attempting to merge unsafe code. Close the test PR without merging, then
  confirm PR #18's checks are accepted. Keep the failure evidence.

No repository administrative settings have been changed in this review, and
no direct merge was attempted. The separate controlled hosted negative test
remains outstanding. The repository also has no tracked root licence file;
an explicit licence decision by the author is required before distributing
an open-source release. Public visibility alone is not a licence.

Stage 5 CLI, GitHub Action, report formats and deployment validation, and
Stage 6 empirical evaluation, remain outside this acceptance review. The
review does not assert universal security, physical Windows scanner support,
or a proven research result.

## Subsequent verified closure

PR #18 merged to main at 333d355 and all three post-merge jobs passed. On 29 December the repository owner confirmed main-branch protection, and disposable [PR #19](https://github.com/ymmiah/OpenSecGate/pull/19) demonstrated both required checks failing and the merge button disabled; it was closed unmerged. [Stage 5 recorded evidence](evidence/stage-5-verification.json). The earlier observations above retain their historical scope.
