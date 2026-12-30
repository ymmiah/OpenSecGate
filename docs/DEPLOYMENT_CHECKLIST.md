# OpenSecGate — Development and Deployment Checklist

**Last updated: 29 December 2026**

This checklist is the quick reference for the current development sequence. The six-stage roadmap follows the interim report; development CI was introduced early to verify changes as they are made.

> **Current stage** — Stage 5 CLI, reporting and GitHub Action integration; [Stage 5 integration](STAGE_5_INTEGRATION.md). Stage 4 is merged; main branch enforcement verified.
>
> **Next task** — Review Stage 5 integration and verify its hosted acceptance; complete independent external consumer and release checks before code freeze; actual online OSV synthetic runner verified.
>
> **Next milestone:** Stage 5 CLI and GitHub Action integration after Stage 4 review.
>
> **Planned code freeze:** 12 February 2027.

[Development logbook](LOGBOOK.md) · [Implementation record](IMPLEMENTATION_RECORD.md) · [Project diagrams](DIAGRAMS.md) · [Dependency versions](DEPENDENCIES.md) · [GitHub Actions](https://github.com/ymmiah/OpenSecGate/actions)

## 1. Progress at a glance

| Stage | Work | Status |
| --- | --- | --- |
| 1 | Setup and common finding format | Schema merged; recurring Dependabot and required merge checks verified |
| 2 | Scanner installation and integration | Four adapters and combined reporting merged in [PR #9](https://github.com/ymmiah/OpenSecGate/pull/9) |
| 3 | Context enrichment | Six signals and combined context replay merged in [PR #16](https://github.com/ymmiah/OpenSecGate/pull/16). |
| 4 | Decision engine | Merged in [PR #18](https://github.com/ymmiah/OpenSecGate/pull/18); all three post-merge checks passed. |
| 5 | CLI, GitHub Action and deployment | Implementation and controlled acceptance in progress; see [Stage 5 integration](STAGE_5_INTEGRATION.md) |
| 6 | Research evaluation | Not started |
| Extension | Jenkins compatibility | Optional implementation and real controller comparison verified; provider switching remains separate |

## 2. Development sequence

### Stage 1 — Setup and common finding format

**Stage 1.1 — Development environment and CI**

- [x] 1.1.01 — Prepare GitHub repository and Python package structure.
- [x] 1.1.02 — Configure and pin direct development dependencies and build backend.
- [x] 1.1.03 — Add shared CI test script.
- [x] 1.1.04 — Configure GitHub Actions for pushes, pull requests and manual runs.
- [x] 1.1.05 — Verify package installation and two smoke tests on Python 3.11.18 and 3.15.3.
- [x] 1.1.06 — Verify Ruff and dependency consistency checks on both Python versions.
- [x] 1.1.07 — Upload JUnit, commit and dependency environment evidence.
- [x] 1.1.08 — Configure grouped Dependabot updates every Monday at 09:00 UK time.
- [x] 1.1.09 — Merge dependency configuration PR and verify all four initial Dependabot jobs.
- [x] 1.1.10 — Update README, development logbook and seven Figma diagrams.
- [x] 1.1.11 — Verify the first weekly Dependabot execution on or after 14 December 2026. [Pip](https://github.com/ymmiah/OpenSecGate/actions/runs/49255608648) and [Actions](https://github.com/ymmiah/OpenSecGate/actions/runs/49255608596) succeeded; recurring runs confirmed in the acceptance review.
- [x] 1.1.12 — Main protection requires both Python checks with no administrator bypass. [PR #19](https://github.com/ymmiah/OpenSecGate/pull/19) failed both required checks, merge disabled, then closed unmerged. [Negative CI](https://github.com/ymmiah/OpenSecGate/actions/runs/52447847086).

**Stage 1.2 — Common finding schema and validation (MERGED)**

Implemented v1 contract and verified tests: [FINDING_SCHEMA.md](FINDING_SCHEMA.md) and [CI run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829). PR #2 was merged; the recorded author approval and final checks are in the PR.

- [x] 1.2.01 — Review and agree the common finding fields, types and categories (v1 contract defined; approval recorded in PR #2).
- [x] 1.2.02 — Define required and optional fields, severity and unknown values.
- [x] 1.2.03 — Implement the common finding model and validation errors.
- [x] 1.2.04 — Define stable identifiers and test repeatability.
- [x] 1.2.05 — Test valid findings, missing fields, invalid types and location handling.
- [x] 1.2.06 — Test serialisation, safe metadata and sensitive-data handling.
- [x] 1.2.07 — Define how failed scans differ from successful scans with zero findings.
- [x] 1.2.08 — Verify the model and validation tests on both CI Python versions.
- [x] 1.2.09 — Review and merge the schema PR; update documentation, diagrams and logbook (PR #2 merged; documentation updated).

### Stage 2 — Scanner integration

**Stage 2.1 — Scanner readiness (MERGED)**

All four tools passed installation, version checks and positive/negative synthetic tests. The initial upstream release comparison passed and PR #3 merged. The weekly scheduled trigger is verified: 15 December succeeded, 21 December detected changed releases, and 28 December passed after the pin update. PR #5 updates the scanner pins after the 23 December release comparison. See [SCANNERS.md](SCANNERS.md) and [PR #3](https://github.com/ymmiah/OpenSecGate/pull/3).

- [x] 2.1.01 — Recheck official releases and compatibility; pin selected scanner versions.
- [x] 2.1.02 — Implement shared, verified scanner installation and version-check commands.
- [x] 2.1.03 — Verify installation and execution of Semgrep, OSV-Scanner, Gitleaks and zizmor.
- [x] 2.1.04 — Establish external scanner update monitoring beyond existing Dependabot coverage.

**Stages 2.2–2.5 — Individual adapters**

- [x] 2.2.01 — Prepare sanitised Semgrep SARIF fixtures; implement and test the Semgrep adapter. [PR #5](https://github.com/ymmiah/OpenSecGate/pull/5) merged; [CI #28](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915426) and [scanner readiness #12](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915534) passed. See [Semgrep adapter](SEMGREP_ADAPTER.md).
- [x] 2.3.01 — Prepare sanitised OSV-Scanner fixtures; implement and test the OSV adapter. [PR #6](https://github.com/ymmiah/OpenSecGate/pull/6) merged; [CI #30](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326560) and [scanner #14](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326275) passed. See [OSV adapter](OSV_ADAPTER.md).
- [x] 2.4.01 — Prepare synthetic, non-live secret fixtures; implement and test the Gitleaks adapter. 274 local tests and actual smoke checks passed; [CI #32](https://github.com/ymmiah/OpenSecGate/actions/runs/51234027026) passed both Python versions and [scanner readiness #16](https://github.com/ymmiah/OpenSecGate/actions/runs/51234026993) passed. [PR #7](https://github.com/ymmiah/OpenSecGate/pull/7) merged; see [Gitleaks adapter](GITLEAKS_ADAPTER.md).
- [x] 2.5.01 — Prepare zizmor fixtures; implement and test the workflow adapter. 355 local tests and actual smoke checks passed; [CI #35](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360194) passed both Python versions and [scanner readiness #19](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360116) passed. [PR #8](https://github.com/ymmiah/OpenSecGate/pull/8) merged. See [zizmor adapter](ZIZMOR_ADAPTER.md).

**Stage 2.6 — Combined integration**

- [x] 2.6.01 — Convert all four scanner outputs to the common format. See [the combined report specification](COMBINED_SCANNERS.md).
- [x] 2.6.02 — Test empty, malformed, unsupported and failed scanner reports. 82 integration cases passed in the 437-test suite.
- [x] 2.6.03 — Verify combined results, record scanner versions and preserve evidence. See [the fresh synthetic report](evidence/stage-2-6-combined.json).
- [x] 2.6.04 — Review and merge integration changes with passing CI and update documentation. [PR #9](https://github.com/ymmiah/OpenSecGate/pull/9) merged. [CI #40](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048848) and [scanner readiness #23](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048843) passed.

### Stage 3 — Context enrichment

- [x] 3.01 — Direct or transitive dependency. Matches OSV findings to npm and pip evidence. [PR #10](https://github.com/ymmiah/OpenSecGate/pull/10) merged. [CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51299296164) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51299296244) passed after merge. See [method and tests](DEPENDENCY_CONTEXT.md).
- [x] 3.02 — Production or development dependency. [PR #11](https://github.com/ymmiah/OpenSecGate/pull/11) merged. [Post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51301047423) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51301047617) passed.
- [x] 3.03 — Imported in source code. [PR #12](https://github.com/ymmiah/OpenSecGate/pull/12) merged. [Post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51302319995) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51302320204) passed.
- [x] 3.04 — Known exploitation: CISA KEV and EPSS. [PR #13](https://github.com/ymmiah/OpenSecGate/pull/13) merged and the [post-merge test suite](https://github.com/ymmiah/OpenSecGate/actions/runs/51314720844) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51314720810) passed.
- [x] 3.05 — Secret location: live code or fixture. [PR #14](https://github.com/ymmiah/OpenSecGate/pull/14) merged. [Post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51315786352) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51315786347) verify the stage.
- [x] 3.06 — Workflow privilege: write permissions, risky triggers and unpinned actions. [Method and saved comparison](WORKFLOW_CONTEXT.md).
- [x] 3.07 — Handle unknown and inapplicable context safely. [PR #15](https://github.com/ymmiah/OpenSecGate/pull/15) merged with [passing post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51329803080) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51329803115).
- [x] 3.08 — Test all six signals, combined enrichment and error handling. See [method and replay](COMBINED_ENRICHMENT.md).
- [x] 3.09 — Context replay [PR #16](https://github.com/ymmiah/OpenSecGate/pull/16) merged; [post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979162) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979158) passed. Evidence and documentation updated.

### Halfway development milestone

- [x] H.01 — Complete the first three development stages; 1.1.12 now verified.
- [x] H.02 — Stored demonstration of four scanner outputs, common findings and six context signals, [combined context replay](COMBINED_ENRICHMENT.md).
- [x] H.03 — Automated integration tests and the [saved demonstration evidence](evidence/stage-3-08-enrichment.json) verified.

This is a proposed development checkpoint, not a percentage of an academic mark.

### Stage 4 — Decision engine

- [x] 4.01 — Define and validate the weights and thresholds in policy.yml.
- [x] 4.02 — Implement context-aware PASS, WARN and BLOCK decisions with written reasons.
- [x] 4.03 — Enforce the fixed safety rule: KEV-listed vulnerabilities and live secrets must BLOCK.
- [x] 4.04 — Ensure a scanner, input or policy failure cannot produce a clean PASS.
- [x] 4.05 — Test decision boundaries, safety overrides and invalid policy.
- [x] 4.06 — [PR #18](https://github.com/ymmiah/OpenSecGate/pull/18) merged; [post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/52421712695) passed 1,000 tests per Python version and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/52421712631) passed.

### Stage 5 — CLI, GitHub Action and deployment

- [x] 5.01 — Implement and test the CLI and documented exit-code behaviour.
- [x] 5.02 — Package the OpenSecGate GitHub Action and define inputs and outputs; hosted acceptance tracked below.
- [x] 5.03 — Generate written reasons, job summary, HTML report and SARIF output; opt-in public publication now locally tested (hosted consumer confirmation outstanding).
- [x] 5.04 — Read-only workflow permissions and deliberate synthetic-only artifact upload verified in [hosted Action acceptance](https://github.com/ymmiah/OpenSecGate/actions/runs/52448581376); no automatic upload of caller data.
- [x] 5.05 — Hosted Action saved PASS/WARN/BLOCK and incomplete offline BLOCK verified. Actual four-scanner local CLI PASS and policy BLOCK verified with explicitly approved synthetic OSV query; Action wire verifier accepted both. [Live evidence](evidence/stage-5-live-advisory/verification.json). No recurring online hosted scan claimed.
- [ ] 5.06 — Separate local synthetic consumer verified; independent hosted repository using a reviewed ref and release traceability remain outstanding.
- [ ] 5.07 — Regression tests and usage documentation added; hosted final review and release decisions pending.
- [ ] 5.08 — Freeze and tag the evaluated version by the planned 12 February 2027 date.

### Stage 6 — Research evaluation

- [ ] 6.01 — Prepare 60 labelled benchmark cases, including 10 context traps.
- [ ] 6.02 — Implement the severity-only comparison and use identical stored scanner evidence.
- [ ] 6.03 — Independently label a sample and measure agreement using Cohen's kappa.
- [ ] 6.04 — Measure precision, recall, F1-score and high-risk miss rate.
- [ ] 6.05 — Conduct ±50% weight sensitivity and context-signal ablation tests.
- [ ] 6.06 — Measure pipeline overhead across 5–10 public repositories.
- [ ] 6.07 — Preserve results, versions, fixtures and evaluation limitations.
- [ ] 6.08 — Complete evaluation documentation and final demonstration.

### Optional extension — Jenkins

This is not a prerequisite for the assessed GitHub Actions evaluation.

- [x] J.01 — Verified a disposable Jenkins LTS 2.580.3 controller and dedicated trusted Linux environment, Python 3.11.18.
- [x] J.02 — Added Jenkinsfile and wrapper for the installed CLI and shared report verifier; tested actual first-build parameter handling.
- [x] J.03 — Real GitHub artifact versus actual Jenkins controller comparison verified identical core source hashes, fixture bundles, 30/30 output hashes and 5/5 completion markers. [Comparison](PIPELINE_COMPARISON.md).
- [ ] J.04 — Jenkins actual FAIL/UNSTABLE/SUCCESS behaviours verified; trusted GitHub commit-status publication and controlled provider handover remain unconfigured.
- [ ] J.05 — Jenkins operator guide and actual comparison evidence recorded; no provider switch or rollback performed. Research baseline unchanged.

## 3. Verification evidence

| Completed work | Evidence |
| --- | --- |
| Package setup | [Initial setup](https://github.com/ymmiah/OpenSecGate/commit/4c2763c07b0b2f92ff145204e7b832bbe6d0fcd4) |
| First development CI | [Run #1](https://github.com/ymmiah/OpenSecGate/actions/runs/48515327817) |
| Dual Python compatibility | [Run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340) |
| Dependabot configuration | [Merged PR #1](https://github.com/ymmiah/OpenSecGate/pull/1) |
| Initial Dependabot checks | [Python packages](https://github.com/ymmiah/OpenSecGate/actions/runs/48517488990), [GitHub Actions](https://github.com/ymmiah/OpenSecGate/actions/runs/48517489365) |
| Figma diagrams on GitHub | [Diagram documentation](DIAGRAMS.md), [commit](https://github.com/ymmiah/OpenSecGate/commit/5e8e2a76d24760ccead7927d024ae0705ee25321) |
| Common finding schema v1 | [PR #2 CI run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829) — 73 tests passed on each Python version |
| Latest reviewed main-branch development CI | [Run #40](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048848) — Stage 2.6 passed on both Python versions (historical baseline) |
| Scanner readiness | [Scanner run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829) — all four installations, versions, positive/negative checks and release review passed; scheduled runs verified in the acceptance review |

## 4. How to keep this checklist current

For every development task, review the plan first, implement the agreed changes on a branch, test locally where possible, open a pull request, verify CI, review the results and merge only when appropriate.

Update this checklist and the logbook after each meaningful verified change. Keep task IDs stable, preserve completed work, move the **Next task** label to the next outstanding implementation item and add links to the relevant commits, pull requests or workflow runs. Tick a box only when all parts of that task have been evidenced. Leave partially completed tasks unchecked and describe their status in the logbook. If a regression invalidates a completed check, reopen it and record why.

Planned work, successful package smoke tests and actual security-gate functionality must remain distinct. Do not tick an installation, deployment, scheduled run or evaluation task just because its configuration exists. GitHub Markdown checkboxes are a version-controlled status record, not an automatic test result.


