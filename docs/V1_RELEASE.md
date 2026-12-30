# OpenSecGate v1.0.0

OpenSecGate is an open-source contextual security gate for Python and npm CI/CD.
Its original source is distributed under the MIT licence. Third-party scanners
and dependencies retain their respective licences and are not relicensed by
OpenSecGate. The Action installs reviewed scanner versions from their official
sources rather than bundling third-party binaries into this repository.

## Verified deployment engineering

The corrected hosted engineering revision bfbcce8e9509c86322dc462ffe831ea68a778820
passed both Python CI jobs (1,402 tests each), scanner readiness and Stage 5
integration. See [PR #21](https://github.com/ymmiah/OpenSecGate/pull/21).

The owner-approved [synthetic consumer](https://github.com/ymmiah/OpenSecGate-Consumer-Test)
uses committed inert data, not a deployed application. All four scanners
succeeded on the positive control and the gate BLOCKed with 7 findings:
5 public dependency advisories, 1 synthetic code-rule match and 1 inert
secret marker. Six non-secret findings were published to
[GitHub code scanning](https://github.com/ymmiah/OpenSecGate-Consumer-Test/security/code-scanning).
The initial incomplete-scan result was withheld; the exact Gitleaks byte
count was corrected without reducing coverage strictness.

After reviewed correction of the synthetic declaration and markers, the
[PR](https://github.com/ymmiah/OpenSecGate-Consumer-Test/pull/1) and its merged
main branch returned PASS with all four scanners successful and zero findings.
The [bot comment](https://github.com/ymmiah/OpenSecGate-Consumer-Test/pull/1#issuecomment-8215434248)
was updated rather than duplicated. GitHub showed zero open and six closed
code-scanning alerts without manual dismissal. Actual hosted integration
reports matched Jenkins (35/35 files); seven local pipeline scenarios matched
(49/49 files). The local v1.0 preparation includes version/licence packaging
and small presentation changes, retaining all scanner and policy logic.

## Installation and use

Reviewed action owners should pin an exact full commit SHA from the release.
Use the CLI installation and reviewed configuration in
[Stage 5 integration](STAGE_5_INTEGRATION.md), and
[GitHub publication](GITHUB_PUBLICATION.md) for opt-in remote publishing.
The separately supported [Jenkins guide](JENKINS_GUIDE.md) explains the
trusted local agent demonstration. No online model or paid decision service
is required. Online OSV queries need explicit approval; missing offline
advisory data fails closed.

## Research boundary

These are controlled engineering acceptance results, not a claim that the
context-aware gate is more accurate than a severity-only comparator. The
formal labelled 60-case study, sensitivity analysis and paired public-repository
timings are separate work and must follow the approved evaluation protocol.
