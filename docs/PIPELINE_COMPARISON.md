# Actual GitHub Actions and Jenkins pipeline comparison

**29 December 2026 · Optional Jenkins compatibility (not part of the
assessed GitHub Actions research benchmark)**

This record compares real provider executions, not a simulation of a pipeline.
The GitHub-hosted consumer Action acceptance ran on exact candidate head
`69a7409a6a90f0e43e3242fbde3a6561fac8e480` in
[workflow run 52451565848](https://github.com/ymmiah/OpenSecGate/actions/runs/52451565848),
job 162258692002. The Jenkins comparison ran on an isolated, disposable
**actual Jenkins LTS 2.580.3 controller**, using Python 3.11.18 and the
reviewed Jenkinsfile checkout. The final controller-local job was
`OpenSecGate-Jenkins-Pilot`, builds 1–5.
The Jenkins controller, Git plugin versions, WAR and plugin hashes, source
hashes and actual Jenkins REST build statuses are preserved in
[stage-5-jenkins-verification.json](evidence/stage-5-jenkins-verification.json).

The Jenkins Git revision is a separate local test snapshot; it was never
pushed. The verified source hashes show the policy, CLI, runner, scanner
pins, fixture generator and Action verifier are identical to the matching
GitHub candidate. The Jenkins-specific files were exercised in the
controller. Both providers used the same four hashed stored-report
bundles and a separate actual offline synthetic scan, with the same
evidence date (23 December 2026).

## Observed results

| Test | Gate / exit | Findings | GitHub Action (actual asserted step outcome) | Jenkins actual job | Identical normalised report files |
| --- | --- | ---: | --- | --- | ---: |
| Clean saved replay | PASS / 0 | 0 | SUCCESS | #1 SUCCESS | 6/6 |
| Warning saved replay | WARN / 1 | 1 | SUCCESS, warning | #2 UNSTABLE | 6/6 |
| Policy-block saved replay | BLOCK / 2 | 13 | FAILURE | #3 FAILURE | 6/6 |
| Invalid saved evidence | BLOCK / 3 | 0 | FAILURE | #4 FAILURE | 6/6 |
| Actual offline synthetic scan | BLOCK / 3, PARTIAL | 5 | FAILURE | #5 FAILURE | 6/6 |

**30 of 30 normalised report file hashes are identical. All five completion
markers are also byte-identical.** The GitHub acceptance workflow is green
because its test explicitly expected each negative outcome; a normal
consumer build without the test's continue-on-error setting would stop
on BLOCK. Jenkins WARN is deliberately UNSTABLE rather than a clean
SUCCESS. Both providers expose the same exit-code semantics.

The live offline scan executed all four pinned tools. Semgrep, Gitleaks and
zizmor succeeded and five findings were preserved; the missing reviewed OSV
database caused OSV exit 127, making the scan PARTIAL/BLOCK. No extra online
OSV query was performed as part of this provider comparison. The separate
[user-authorised live online scan evidence](evidence/stage-5-live-advisory/verification.json)
records actual complete local CLI PASS/BLOCK outcomes; it is not a hosted
Jenkins online run.

![Real GitHub Actions and Jenkins results compared](evidence/stage-5-screenshots/09-actual-github-jenkins-comparison.png)

![Rendered transcript of actually executed Jenkins jobs](evidence/stage-5-screenshots/10-executed-Jenkins-console-transcript.png)

These are labelled renders of the actual controller API/build log evidence
and the downloaded hosted artifact comparison, not fabricated provider
screens or native Jenkins/GitHub UI captures.

## Reproduce the comparison without network access

The original synthetic-only GitHub Actions artifact ZIP was downloaded
through the GitHub connector and matched the digest returned by GitHub:
artifact 18113724736, SHA-256
`66f64571650a624d48b7eabb733c6213078ce732bd91e280494cf7cb392cdb60`.
The repository retains the original archive:
[Github verified synthetic outputs](evidence/stage-5-github-actions-normalized-69a7409.zip).
The local controller generated the separate
[Jenkins verified synthetic outputs](evidence/stage-5-jenkins-final-normalized.zip).
Both contain exactly 35 normalised files, including the five completion
markers. No raw scanner output, original credentials, target source
contents, controller configuration or tokens are included.

```bash
python scripts/compare_pipeline_evidence.py \
  --github-artifact docs/evidence/stage-5-github-actions-normalized-69a7409.zip \
  --jenkins-artifact docs/evidence/stage-5-jenkins-final-normalized.zip \
  --jenkins-evidence docs/evidence/stage-5-jenkins-verification.json \
  --output /tmp/open-sec-gate-comparison.json
```

A successful run verifies each archived file against its original marker,
checks controller results against the reported Jenkins build evidence and
compares all output hashes. Exit 1 indicates a difference; exit 2 indicates
invalid or incomplete evidence. It does not create a new pipeline run or
authenticate an archive's origin. The already-observed actual provider runs
supply that provenance. The [recorded comparison](evidence/stage-5-pipeline-comparison.json)
contains the 30 comparisons, source archive hashes and five outcomes.

## Defects found during actual Jenkins validation

- First-controller parameter handling: the first submitted build arrived
  before Declarative Pipeline registered job parameters. Jenkins filtered
  the undefined environment, so the first clean replay failed safely.
  Explicit parameter mapping corrected it; fresh-controller retests
  succeeded without changing global security settings.
- Date parity: Jenkins originally defaulted to 29 December whereas the
  GitHub offline fixture used 23 December. The four stored reports were
  byte-identical; three date-bearing offline report files differed.
  Adding an explicit scan evidence date option and re-running the real
  local controller with the matched date resulted in 30/30 matching
  output hashes and 5/5 completion markers.

All **18 actual Jenkins builds** across four disposable controllers,
including earlier failures/retests, are retained in the Jenkins verification
record. Each final build result is independently supported by its REST
status and fixed, sanitised console lines. Controller and plugin installation
were isolated from existing Jenkins projects; the temporary controllers
were stopped. No production deployment occurred.

Final local regression: **1,155 passed on each** Python 3.11.18 and 3.15.3,
Ruff and dependency checks passed. This includes 21 Jenkins-specific cases
and three artifact comparison regressions; original context and decision
replay digests remain byte-identical.

## What remains separate

The optional extension does not alter the GitHub-only assessed scope,
policy or held-out research benchmark. No Jenkins commit-status token,
trusted GitHub provider switching, main protection alteration or production
deployment was performed. Independent hosted consumer installation at an
approved release ref and the assessed release/code freeze remain separate
work. A new Jenkins online OSV query is not included in this comparison;
the opt-in and its transport restrictions are tested using deterministic
no-network unit tests. See [Jenkins setup](JENKINS_GUIDE.md) for operator
instructions and [beginner guide](USER_GUIDE.md) for the normal workflow.
