# OpenSecGate — Development Logbook

This logbook records the work completed on OpenSecGate, the decisions made during development, problems identified and what needs to happen next. Entries are dated and linked to repository changes where possible. Planned work is kept separate from work that has actually been completed.

The project follows the six-stage development roadmap in the [README](../README.md). The planned code-freeze date is **12 February 2027**; evaluation follows the code freeze.

See the [development and deployment checklist](DEPLOYMENT_CHECKLIST.md) for the current task, completed checks and remaining sequence. See [Project diagrams](DIAGRAMS.md) for the visual development and research-method overview.

## Development progress

| Stage | Description | Status |
| --- | --- | --- |
| 1 | Setup and common finding format | Schema merged. Infrastructure follow-up items are tracked in the checklist. |
| 2 | Scanner integration | Four adapters and combined reports merged. |
| 3 | Context enrichment | Dependency relationship merged. Production and development scope tested. |
| 4 | Decision engine | Not started |
| 5 | GitHub Action | Not started |
| 6 | Evaluation | Not started |

---

## 19 November 2026 — Initial project setup and development plan

**Stage:** 1 — Setup and common format  
**Focus:** Confirm the project scope, prepare the repository and agree the order of development.

### Work carried out

Today I reviewed the OpenSecGate interim project report and used it to confirm what the tool is meant to do. The project will use Semgrep, OSV-Scanner, Gitleaks and zizmor to collect security findings. OpenSecGate will then convert those results into one format, add six context signals and apply the rules in `policy.yml` to return PASS, WARN or BLOCK.

I also confirmed that this is a Python 3.11 command-line project which will later be packaged as a GitHub Action. The scope remains npm and PyPI projects running through GitHub Actions. It will not include a web interface or machine-learning-based decisions.

The repository was prepared for the first development stage. The README was expanded to describe the architecture, scope, required tools, development stages and evaluation plan. It was then revised to keep the public documentation focused on the project itself.

The following starting files and folders were added to the repository:

| File or folder | Purpose |
| --- | --- |
| `pyproject.toml` | Defines the Python 3.11 package, setuptools build configuration and optional development dependencies (`pytest` and `ruff`) |
| `.gitignore` | Excludes local virtual environments, Python caches, build outputs and local configuration files |
| `src/opensecgate/__init__.py` | Creates the initial Python package |
| `src/opensecgate/adapters/__init__.py` | Prepares the package for individual scanner adapters |
| `tests/` | Provides a location for tests and scanner-output fixtures |

The six development stages were agreed in order: setup and common format; scanner integration; context enrichment; decision engine; GitHub Action; and evaluation.

### Decisions and reasons

The first adapter will handle Semgrep's **SARIF 2.1.0** output. This gives the project a clear starting point without needing to integrate all four scanners at once.

The normalised finding format will be defined before the adapter logic. This should make it easier for the other three adapters to return information in the same structure.

The first parser can use Python's standard `json` module, so there is no need to add a third-party SARIF library at this stage. `pytest` and `ruff` are configured as development dependencies. Other packages will be introduced when the related features are ready.

### Problems, risks and limitations

The main issue at this stage is making sure findings from different tools can be represented consistently without losing useful evidence. SARIF reports may also omit optional fields, so the adapter will need to handle these cases safely.

It is important to distinguish between **a valid scan with zero findings** and **a scanner report that could not be read**. An invalid report must not produce a clean PASS.

The repository structure has been committed, but there is **no implemented finding model, scanner adapter, policy engine or executable GitHub Action yet**. No local installation, unit-test run or successful build has been verified for this entry.

### Next work

1. Write and review the common `Finding` schema, including required and optional fields.
2. Create the first tests for that schema.
3. Obtain a genuine Semgrep SARIF sample with sensitive details removed.
4. Implement and test the Semgrep adapter incrementally.
5. Record the results, problems and relevant commits in the next logbook entry.

### Evidence of progress

The following Git commits record the documentation and setup changes made today:

- [`0c3ca249`](https://github.com/ymmiah/OpenSecGate/commit/0c3ca249a8c6e1452f3a9df83dc061fb310cbfa1) — Initial README development plan.
- [`b125db0c`](https://github.com/ymmiah/OpenSecGate/commit/b125db0c0e) — README wording revised for public documentation.
- [`657e37a7`](https://github.com/ymmiah/OpenSecGate/commit/657e37a768) — README aligned with the interim report.
- [`5428c7ee`](https://github.com/ymmiah/OpenSecGate/commit/5428c7ee21ff7cd514c3ee7233b273057e30aca2) — `.gitignore` added.
- [`4c2763c0`](https://github.com/ymmiah/OpenSecGate/commit/4c2763c07b0b2f92ff145204e7b832bbe6d0fcd4) — Python package configuration added.
- [`567a63b6`](https://github.com/ymmiah/OpenSecGate/commit/567a63b62ef0ad07ed462927aa4405020b82b777) and [`e3dcdfb2`](https://github.com/ymmiah/OpenSecGate/commit/e3dcdfb2dda2c489ea4429b7a4ae4ae2e4ca4869) — Initial source packages created.
- [`fac0a1fe`](https://github.com/ymmiah/OpenSecGate/commit/fac0a1feda056153f3cd77bd3d6bc931ab98d019) — Test directory prepared.
- [`ae0ac767`](https://github.com/ymmiah/OpenSecGate/commit/ae0ac767cf1ed17831668d35adc66049639cc187) — README updated to reflect the repository setup.

**End-of-day position:** Stage 1 has started. The repository now has its basic Python structure and documentation. The normalised finding schema and its tests are the next items to complete.

---

## 10 December 2026 — Initial GitHub Actions testing pipeline

**Stage:** 1 — Setup and common format  
**Focus:** Establish automated checks before developing the finding schema and scanner adapters.

### Work carried out

The development repository now has a GitHub Actions workflow which checks the Python 3.11 environment, installs the package and development dependencies, runs Ruff and pytest, and uploads test evidence. It is triggered by pushes to `main`, pull requests targeting `main` and manual runs.

| File | Change |
| --- | --- |
| `tests/test_setup.py` | Added two smoke tests for the Python version and package imports/installation. |
| `scripts/ci.sh` | Added shared commands for linting, testing and recording the commit and installed dependencies. |
| `.github/workflows/ci.yml` | Added the development CI workflow, using read-only repository permissions and pinned action commit hashes. |

### Decisions and reasons

The test commands are kept in a separate shell script so that a future Jenkins pipeline can call the same commands on a compatible Linux agent. GitHub Actions remains the primary platform in the project scope. Jenkins compatibility and switching will be tested later as an extension.

The initial tests are deliberately small. Their purpose is to establish that the project installs and that the testing environment works before testing the security logic itself.

### Verified test results

| Check | Result |
| --- | --- |
| GitHub Actions run | Success — run #1 |
| Python | 3.11.18 |
| Package installation | Successful |
| Ruff (0.17.6) | All checks passed |
| pytest (9.2.0) | 2 passed in 0.01 seconds |
| Evidence upload | Successful — `ci-evidence` |

The uploaded evidence includes the JUnit test report, commit SHA and installed dependency list. The initial artefact is retained for 14 days. The workflow ran against commit `a7e4d908f2c1cabfc9196dfffafb1a82ede2d1eb`.

Evidence: [GitHub Actions run #1](https://github.com/ymmiah/OpenSecGate/actions/runs/48515327817).

Relevant commits:

- [`60ccf702`](https://github.com/ymmiah/OpenSecGate/commit/60ccf7023cdc2c3fd70f8edcf3ad0f3eb5cd7837) — Initial package smoke tests.
- [`f8bfe9ec`](https://github.com/ymmiah/OpenSecGate/commit/f8bfe9ec35fbbce81c9dc9a0d2e5648c724867f7) — Shared CI commands.
- [`a7e4d908`](https://github.com/ymmiah/OpenSecGate/commit/a7e4d908f2c1cabfc9196dfffafb1a82ede2d1eb) — GitHub Actions workflow.

### Limitations and next work

The successful workflow verifies installation and the two smoke tests only. The finding schema, scanner adapters, context signals and risk engine are not implemented or tested. At the time of the first CI run, the development dependencies used version ranges. The later dependency review below records the subsequent pinning of direct dependencies; transitive dependencies are not yet fully locked. Jenkins and required merge checks have not yet been configured.

Next, define the common finding schema and write tests for its required and optional fields. The Semgrep SARIF adapter will follow after these checks pass.

**End-of-session position:** Stage 1 remains in progress. The automated testing foundation is working; the common finding schema and its validation tests are still outstanding.

---

## 10 December 2026 — Dependency review and Python compatibility

**Stage:** 1 — Setup and common format

The development tools and planned scanner versions were checked against their official release sources. Python 3.11 remains the research baseline, but the CI workflow now also tests Python 3.15.3. The direct development dependencies, build backend and pip bootstrap version were pinned. The GitHub Actions dependencies remain pinned to full commit hashes. The versions are recorded in [DEPENDENCIES.md](DEPENDENCIES.md).

The updated workflow completed successfully on both Python 3.11.18 and Python 3.15.3. Each job passed both smoke tests, Ruff and the dependency consistency check, and uploaded separate evidence artefacts.

Evidence: [commit 36520d68](https://github.com/ymmiah/OpenSecGate/commit/36520d6857b3f6a4a44cac41edcfb5e92ad12376) and [CI run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340).

A follow-up change proposes grouped weekly Dependabot version-update pull requests for Python packages and GitHub Actions. This is intended to make dependency review easier without automatically changing the research environment. At this point in the session, the configuration was pending review and merge. The following entry records the subsequent merge and initial activation; weekly scheduled operation remains to be verified.

The four scanner integrations and Jenkins are still planned. The successful CI result does not demonstrate vulnerability detection or risk evaluation. The next implementation task remains the common finding schema and its tests.

---

## 10 December 2026 — Dependabot activation and end-of-day review

**Stage:** 1 — Setup and common format  
**Focus:** Verify the development infrastructure and document what has actually been completed.

### Work carried out

The dependency update configuration was prepared in PR #1, with Python packages and GitHub Actions grouped into one weekly version-update process. The schedule was set for Monday at 09:00 UK time. After the pull-request checks passed, the PR was merged into `main`. The post-merge development workflow also passed.

Four initial Dependabot jobs then ran on the default branch, two for the Python package ecosystem and two for GitHub Actions. All four completed successfully. The grouped version-check logs reported that no updates were needed for pytest 9.2.0, Ruff 0.17.6, setuptools 84.2.1, checkout 7.0.1, setup-python 7.1.0 and upload-artifact 7.0.2. No dependency update pull request was needed.

### Today's verified results

| Check | Observed result |
| --- | --- |
| Development CI runs as at this review | 6 successful; no failed runs in the retrieved history |
| Python 3.11.18 smoke tests | 2 passed in 0.01 seconds in run #3 |
| Python 3.15.3 smoke tests | 2 passed in 0.03 seconds in run #3 |
| Ruff and dependency consistency | Passed on both Python versions |
| Initial Dependabot jobs | 4 of 4 successful |
| PR #1 | Merged; post-merge CI successful |
| First Monday scheduled update | Not yet due — 14 December 2026, 09:00 UK time |

The two Python jobs ran the same two smoke tests; they are not four distinct test cases. These results confirm that the development environment and dependency checks work. They do not show that OpenSecGate can identify or prioritise vulnerabilities.

### Evidence

- [First CI run](https://github.com/ymmiah/OpenSecGate/actions/runs/48515327817)
- [Dual Python compatibility run](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340)
- [PR #1 and post-merge verification checklist](https://github.com/ymmiah/OpenSecGate/pull/1)
- [Merge commit 1d5e519d](https://github.com/ymmiah/OpenSecGate/commit/1d5e519d77ce83f1b941b5c144654a5dad0b8bb0)
- [Post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/48517474188)
- Initial Dependabot runs: [pip 1](https://github.com/ymmiah/OpenSecGate/actions/runs/48517482894), [pip 2](https://github.com/ymmiah/OpenSecGate/actions/runs/48517488990), [GitHub Actions 1](https://github.com/ymmiah/OpenSecGate/actions/runs/48517485391), [GitHub Actions 2](https://github.com/ymmiah/OpenSecGate/actions/runs/48517489365).

### Visual summary

![Development progress: successful CI and Dependabot activation, with weekly verification and finding schema pending](diagrams/01-development-progress.png)

[Edit diagram in FigJam](https://www.figma.com/board/0sfbtAJ0MBCXz1sHG8OWRh)

A full set of seven explained diagrams is available in [Project diagrams](DIAGRAMS.md), covering today's progress, the CI workflow, dependency updates, proposed architecture, development roadmap, future Jenkins integration and the literature-selection outline.

### Reflection and next work

Having the CI checks in place before developing the adapters means problems can be identified when a change is made, rather than after all the features are built. Keeping the testing commands separate from the CI provider will also make future Jenkins testing easier.

Stage 1 remains in progress. The common finding model and its tests are still missing. The six context signals, scanners and risk engine have not been implemented. The first weekly Dependabot execution is not yet verified, and Jenkins and required merge checks are not configured.

The next step is to define the common finding format and test its required and optional fields. Once that is in place, the Semgrep SARIF adapter can be developed.

---

## 10 December 2026 — Documentation consistency review

The front README was checked against the actual package configuration, CI workflow, Dependabot configuration and recorded test results. The current Python versions, pinned development tools, installation commands, development roadmap and evidence links were updated. The README now distinguishes existing files from the proposed application structure and links directly to the project diagrams.

The documentation commit preceding this review also passed [CI run #7](https://github.com/ymmiah/OpenSecGate/actions/runs/48519180674). The dependency register records the confirmed initial Dependabot results. Historical entries remain in the logbook, with clarification where an earlier status changed later in the session.

No application implementation or test logic was changed in this documentation review. Stage 1 remains in progress; the common finding schema is still the next implementation task.

---

## 10 December 2026 — Development and deployment checklist

A version-controlled [development and deployment checklist](DEPLOYMENT_CHECKLIST.md) was added to make the current task and remaining sequence easy to review. The checklist preserves the six-stage roadmap, records only verified completed tasks and separates the planned Jenkins extension from the assessed GitHub Actions work. Development CI run #10 completed successfully following the diagram update. No application implementation was added in this documentation task.

---

## 10 December 2026 — Stage 1.2 schema design review (draft PR #2)

The proposed finding contract was reviewed against the upstream Semgrep CE, OSV-Scanner, Gitleaks and zizmor documentation. The design now describes required and optional fields, unknown severity, repository-relative locations, safe metadata, a proposed versioned identity rule and explicit scan success/failure/partial outcomes. This is a design review only; the exact identity encoding and actual scanner-output fixtures still need implementation-stage validation.

The draft branch checklist records the two completed design-definition tasks (1.2.02 and 1.2.07). The model, adapter code, validation tests and their CI verification are still outstanding. The draft PR is not ready to merge.

Evidence: [draft PR #2](https://github.com/ymmiah/OpenSecGate/pull/2) and [finding schema design](FINDING_SCHEMA.md).

---

## 10 December 2026 — Stage 1.2 v1 implementation and verification (draft PR #2)

**Work completed:** An AI-assisted implementation of the common finding model, validation exception and synthetic tests was committed in PR #2. The v1 contract now has 15 wire fields, immutable normalised evidence, strict scanner/category and severity rules, explicit optional locations and dependency identities, numeric allowlisted metadata, deterministic SHA-256 finding identifiers, and separate SUCCESS/FAILED/PARTIAL scan outcomes.

**Decisions:** The fixed-order JSON identity encoding excludes severity, message, metadata and timestamps, and uses a source column or optional deterministic occurrence index to distinguish findings. Python's standard library is used, so no new runtime dependency is required. Gitleaks accepts a generic message and does not retain raw secret or match metadata. The adapters still need to sanitise all scanner-supplied evidence; the model alone does not guarantee secret-free reports.

**Test evidence:**

| CI run | Python 3.11.18 | Python 3.15.3 |
| --- | --- | --- |
| [#14](https://github.com/ymmiah/OpenSecGate/actions/runs/48534353577) | Ruff UP035 failure; pytest not executed | Ruff UP035 failure; pytest not executed |
| [#15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829) | Ruff and dependency check passed; 73 tests in 0.15s | Ruff and dependency check passed; 73 tests in 0.07s |

The initial failure identified an import that should use collections.abc.Mapping. This was corrected in [ef1fabe](https://github.com/ymmiah/OpenSecGate/commit/ef1fabe4dfbe9d94daf8d0293fbbd64ef93099b4) without changing the quality checks. Both successful jobs uploaded test evidence. Each ran the same 71 model/validation cases plus the two original smoke tests.

**Documentation:** The Figma schema diagram is stored in the repository, with an editable source link in [FINDING_SCHEMA.md](FINDING_SCHEMA.md). The README, diagram collection and checklist have been aligned with the verified results.

**Limitations and next work:** The project author must review and understand the AI-assisted contribution before merge and follow the applicable academic AI-use requirements. Real scanner integration, adapter sanitisation, context enrichment and risk decisions remain outstanding. The first scheduled Dependabot execution and required merge-check verification are still pending. PR #2 stays open for review; no claim is made that it has been merged.

---

## 10 December 2026 — Stage 2.1 scanner readiness (draft PR #3)

PR #2 was merged and [post-merge CI #17](https://github.com/ymmiah/OpenSecGate/actions/runs/48535735578) passed. PR #3 adds isolated installation and version checks for Semgrep 1.189.0, OSV-Scanner 2.7.1, Gitleaks 8.30.1 and zizmor 1.33.1. Native assets are pinned by SHA-256; the Semgrep wheel is checked against PyPI version metadata. Full transitive dependency locking and independent provenance attestation are not established.

The initial scanner run failed because the zizmor fixture did not return a finding. A revised temporary workflow containing an unpinned action produced the expected finding. Later runs exposed different scanner CLI error codes (OSV 127 and Gitleaks 126). The negative test was revised to require a nonzero exit and a CLI usage diagnostic rather than assuming a common code. [Scanner run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48537036119) verified installation, versions and all four positive smoke checks before failing the negative check. [Development CI #20](https://github.com/ymmiah/OpenSecGate/actions/runs/48537036300) passed 73 tests per Python version. [Scanner run #4](https://github.com/ymmiah/OpenSecGate/actions/runs/48537228373) subsequently passed all four positive and negative smoke checks but failed at the unauthenticated release API rate limit. The synthetic dependency is not installed or executed and the temporary workflow is never run.

**Final verification:** [Scanner run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829) passed installation, four version checks, four positive and four negative smoke checks, upstream release comparison and artefact upload. [Development CI #23](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570767) passed 73 tests on both Python 3.11.18 and 3.15.3 (0.07 seconds each). The read-only GitHub token is scoped to the release-check step, not scanner execution. The scheduled Monday release check remains unverified. The scanner infrastructure is AI-assisted and should be reviewed by the author before merging.

The [scanner documentation](SCANNERS.md), FigJam diagram, README and checklist now reflect this work. Scanner adapters, normalisation of actual reports and context/policy evaluation remain outstanding. No final merge is claimed.

---

## 23 December 2026 — Stage 2.2 Semgrep adapter (implementation review)

**Focus:** Convert Semgrep reports to the v1 model.

The pinned Semgrep 1.189.0 generated actual positive and empty SARIF reports using a harmless synthetic rule. The exporter identifies itself as Semgrep OSS and provides severity in the rule default configuration. The adapter maps rule identity, level and source location, excludes raw message and snippet content, and distinguishes valid empty reports from partial or failed evidence. Fixtures and tests cover malicious paths, invalid JSON, unknown severity, inconsistent rule references and scanner failures.

Local verification on Python 3.12.16: 129 tests passed, including 56 adapter cases, and pinned Ruff 0.17.6 passed. The fresh pinned Semgrep smoke script passed positive, clean and missing-report checks. GitHub compatibility checks and author review are pending. No release pin changes or policy decisions were made; the release-monitoring review remains separate.

**Next:** Review pull-request checks and compatibility before marking 2.2.01 complete. Then begin the OSV-Scanner adapter.

[Adapter documentation](SEMGREP_ADAPTER.md).

## 23 December 2026 — Scanner release review and compatibility retest

[Run #11](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032641) passed the scanner and adapter checks, but the upstream release comparison detected Semgrep 1.190.0 and OSV-Scanner 2.8.1. Release notes for both were reviewed, including OSV-Scanner 2.8.0. The pin manifest was updated with the published OSV-Scanner Linux amd64 digest. The downloaded binary matched that digest, and the Semgrep wheel matched version-specific PyPI metadata.

Fresh strict Semgrep 1.190.0 smoke tests produced identical normalised outcomes to 1.189.0. OSV-Scanner 2.8.1 returned vulnerability advisories for the synthetic requests lockfile (expected exit code 1). The 129-test suite and Ruff passed locally. The release check remains enabled and the complete GitHub scanner workflow will retest the updated pins. Original benchmark fixtures and the Python research baseline are unchanged.

[Scanner update review](SCANNERS.md#scanner-update-review--23-december-2026).

## 23 December 2026 — Stage 2.3 OSV-Scanner adapter

[PR #5](https://github.com/ymmiah/OpenSecGate/pull/5) merged after [CI #28](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915426) and [scanner readiness #12](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915534) passed, closing Stage 2.2.

The pinned OSV-Scanner 2.8.1 generated actual source scan JSON for synthetic requests and lodash lockfiles. The report contained 14 advisory records in nine equivalent vulnerability groups. A separate clean report was captured from a synthetic idna requirements file. No vulnerable package was installed or run. The adapter preserves advisory aliases, package identity and safe source locations, maps OSV's group severity scores and handles exit 1 as findings rather than scanner failure. Invalid or incomplete evidence receives an explicit non-success outcome.

Local verification: 204 tests passed, including 75 new OSV cases and 129 previous tests, with Ruff 0.17.6 passing. The GitHub scanner workflow exercises both npm and PyPI using fresh scan results, replays the clean snapshot and checks failure handling. See [OSV adapter specification](OSV_ADAPTER.md).

**Next:** Verify CI on the OSV adapter branch, then continue with Gitleaks.

## 23 December 2026 — Stage 2.4 Gitleaks adapter

PR #6 merged after [CI #30](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326560) and [scanner #14](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326275) passed. Gitleaks 8.30.1 was verified by archive SHA-256. Actual redacted synthetic directory reports gave exit 23 for one occurrence and exit 0 for a clean scan. The normaliser preserves validated rule and location fields, sets severity UNKNOWN, excludes raw secret and match values and returns explicit outcomes.

Development exposed Ruff C408 and TRY004, resolved by a dictionary literal and TypeError respectively. The initial missing-directory negative smoke check also failed because the scanner returned exit 0 and an empty JSON report despite a warning. Malformed TOML gave a genuine failure (exit 1), which is now used in the smoke test. The missing-directory observation is preserved, and directory and scope validation remain a requirement for the future scanner runner.

Local Python 3.12.16: 274 tests passed (70 new) and Ruff passed. Actual positive, clean and failed-configuration smoke checks passed. See [Gitleaks specification](GITLEAKS_ADAPTER.md), [sanitised evidence](evidence/stage-2-4-gitleaks.json) and [implementation and troubleshooting record](IMPLEMENTATION_RECORD.md), which consolidates earlier implementation methods, errors and fixes. [CI #32](https://github.com/ymmiah/OpenSecGate/actions/runs/51234027026) passed 274 tests in 0.46s (3.11.18) and 0.54s (3.15.3), including Ruff and evidence upload. [scanner readiness #16](https://github.com/ymmiah/OpenSecGate/actions/runs/51234026993) passed all scanner and adapter checks, release comparison and upload. Both runs tested commit 9fe7abcc0db93946567136d2a95c8ba9c243b3b4. PR #7 remains open.

**Next:** Merge the verified Gitleaks adapter when appropriate, then proceed to zizmor.

## 23 December 2026 — Stage 2.5 zizmor adapter

[PR #7](https://github.com/ymmiah/OpenSecGate/pull/7) merged following [CI #33](https://github.com/ymmiah/OpenSecGate/actions/runs/51234307123) and [scanner readiness #17](https://github.com/ymmiah/OpenSecGate/actions/runs/51234307167). zizmor 1.33.1 archive SHA-256 matched the manifest. A synthetic workflow returned two audit findings with exit 14. A clean workflow returned exit 0. The adapter maps local primary locations and severity, converts zero-based coordinates, preserves distinct occurrences and discards raw workflow snippets and annotations.

Ruff TRY004 for a location-kind type check was corrected using TypeError. Actual missing input and malformed YAML returned exit 1. Non-strict collection of a directory with a malformed workflow warned and returned exit 14 with two findings; strict collection failed with exit 1. The report contract requires strict collection and normal severity exit codes. Future runner must verify scan scope.

355 tests passed locally on Python 3.12.16, including 81 new cases. Ruff and real scanner smoke passed. [Specification](ZIZMOR_ADAPTER.md), [local evidence](evidence/stage-2-5-zizmor.json) and [implementation record](IMPLEMENTATION_RECORD.md) preserve details and reproduction commands. [CI #35](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360194) passed 355 tests in 0.38s (3.11.18) and 0.40s (3.15.3), with Ruff and evidence upload. [scanner readiness #19](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360116) passed all four adapter checks, upstream release comparison and upload. Both runs tested commit 0754fde30e6c91973d545364b31521394d926d35. PR #8 remains open.

**Next:** Merge the verified zizmor adapter when appropriate, then complete Stage 2.6 combined scanner integration.

## 23 December 2026 — Stage 2.6 combined scanner integration

[PR #9](https://github.com/ymmiah/OpenSecGate/pull/9) combined four scanner reports into one ordered list with scanner versions, exit codes and diagnostics. It keeps usable evidence when a scanner fails and requires four successful reports for a clean result. The fresh synthetic run returned 13 findings. The clean fixture replay returned zero with all scanners accounted for. The [combined report specification](COMBINED_SCANNERS.md) records the method and the [evidence file](evidence/stage-2-6-combined.json) holds the ledger and findings.

The first fresh Gitleaks test stopped on a warning for its expected marker detection. Reproducing that message alongside a skipped directory showed they needed different treatment. The final check accepts the expected marker count only, verifies redaction and treats skipped inputs as incomplete. [Post-merge CI #40](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048848) passed 437 tests per Python version and [scanner readiness #23](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048843) passed the fresh four-tool check.

## 23 December 2026 — Stage 3.01 dependency relationships

Implemented the first context signal. For npm, the lockfile root shows what the project declared and each installation slot identifies the resolved version. For Python, pip’s report identifies the distributions requested from the project inputs. Both inputs are paired explicitly with the OSV source. A missing, invalid or unmatched input returns UNKNOWN. The [method and worked example](DEPENDENCY_CONTEXT.md) shows how to reproduce the 20 new tests.

The initial Git clone failed TLS certificate validation. The GitHub commit archive was verified file by file against its Git tree and used as the baseline. Ruff rejected three malformed-report test literals under ISC004. Multiline literals corrected the issue. The local baseline passed 437 tests. With the context signal, all 457 passed along with Ruff and the combined fixture replay.

The next planned signal is **3.02 — production or development dependency**.

## 23 December 2026 — Stage 3.02 dependency scope

[PR #10](https://github.com/ymmiah/OpenSecGate/pull/10) merged and both [post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51299296164) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51299296244) passed. Stage 3.02 reused the resolver readers to identify whether the affected version is present in production or development only. The npm lockfile marks development-only entries. The Python path compares a complete production resolution with a development resolution using the same environment.

The three local packages reproduced the same results in npm and pip. The runtime package was classified as production. The test package and its transitive helper were development-only. Missing or invalid production evidence and a mismatched Python environment both led to an unknown development classification. The [scope method](DEPENDENCY_SCOPE.md) records the code, exact resolver options and saved fixtures.

Ruff reformatted the two edited Python files. The lint check and all 470 tests passed on Python 3.12.16. The next planned signal is **3.03 — imported in source code**.

## 23 December 2026 — Stage 3.03 static import evidence

[PR #11](https://github.com/ymmiah/OpenSecGate/pull/11) merged and both post-merge workflows passed. Added source import classification for Python and npm. Python uses AST import nodes and an explicit distribution mapping. Node parses the supplied module text without loading or executing dependencies. An unreadable source or unavailable parser makes otherwise negative evidence unknown.

Ruff reformatted the two new Python files, then lint and 480 tests passed. The test suite deliberately checked malformed Python, a missing Node executable and a JavaScript module that throws if evaluated. See [the method, supported files and reproduction commands](IMPORT_CONTEXT.md). The next planned signal is **3.04 — known exploitation evidence**.

## 23 December 2026 — Stage 3.04 KEV and EPSS evidence

[PR #12](https://github.com/ymmiah/OpenSecGate/pull/12) merged and [both Python jobs](https://github.com/ymmiah/OpenSecGate/actions/runs/51302319995) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51302320204) passed. Stage 3.04 matches CVE aliases to complete dated snapshots. The first EPSS replay returned INVALID because a decimal-only check rejected scientific notation. The corrected parser validated the full official gzip and retained nine scores for the nine synthetic dependency findings. The CISA snapshot contained none of those nine CVEs. A preview ended with a broken pipe after its first lines, and the full read succeeded through Python.

All 489 local tests passed. The [method and replay record](EXPLOITATION_CONTEXT.md) records dates, commands and source digests. The next signal is **3.05 — secret location**.

## 23 December 2026 — Stage 3.05 secret locations

[PR #13](https://github.com/ymmiah/OpenSecGate/pull/13) merged and both [post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51314720844) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51314720810) passed. Stage 3.05 classifies the reported location as application, reviewed fixture or unknown. Application rules take precedence. Fixture labels require an exact reviewed file. The classifier uses redacted evidence and keeps the original finding ID.

Ruff formatted one test file. All 510 tests passed, including 21 new cases that cover boundary matching, ambiguous locations, invalid rules and the saved Gitleaks fixture. The [method and reproduction commands](SECRET_CONTEXT.md) show the fixture rule and test scenarios. The next planned signal is **3.06 — workflow privilege**.

## 23 December 2026 — Stage 3.06 workflow privilege

[PR #14](https://github.com/ymmiah/OpenSecGate/pull/14) merged. [Post-merge CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51315786352) and [scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51315786347) verify the secret location work. Stage 3.06 joins zizmor findings to an explicitly paired workflow file. It records write declarations, selected risky events and unpinned remote references. The implementation pins PyYAML 6.0.5 and uses a restricted base loader so the GitHub `on` key retains its literal value.

During implementation, a patch failed because Ruff had reformatted the surrounding block. The change was reapplied to the formatted code, and the test suite exercised malformed jobs and missing permissions. Ruff, dependency checks and 528 local tests passed. The [saved comparison and reproduction steps](WORKFLOW_CONTEXT.md) show both the synthetic workflow and the merged CI workflow.

The next task is **3.07 — handling unknown and inapplicable context**.

## 23 December 2026 — Stage 3.07 context evidence states

Continued the context changes on draft [PR #15](https://github.com/ymmiah/OpenSecGate/pull/15) because Stage 3.06 was still awaiting merge. The shared state model retains unknown reasons and makes inapplicability explicit by finding category. Known false, zero and empty values keep their meaning. Context with a different finding ID is rejected before policy use.

Ruff formatted both edited files and passed. All 539 local tests passed, including 11 new cases for unavailable data, observed negatives, category applicability and identity checks. The [context state contract](CONTEXT_STATES.md) records the rules and reproduction commands. Stage 3.08 will verify the combined enrichment flow and error handling.

## 23 December 2026 — Stage 3.08 combined context replay

[PR #15](https://github.com/ymmiah/OpenSecGate/pull/15) merged and both post-merge workflows passed. The new enrichment entry point joins all six context providers by finding position. The first replay uses synthetic context inputs with 13 findings from the four saved scanner reports. The second replay supplies malformed EPSS input and omits the workflow source. The affected signals remain unknown while the original scan result and independent evidence are preserved.

The first evidence preview could not find the report because the script used the scanner-only output directory. The default path was corrected to reports/context/enrichment.json and the replay was regenerated. Five integration cases cover complete enrichment, malformed and missing context, an unreadable scanner report, a clean report and repeated identities. Ruff formatted all three edited Python files. All 544 tests passed locally. The [combined workflow notes and comparison](COMBINED_ENRICHMENT.md) give the reproduction commands.

## 28–29 December 2026 — Stage 4.01–4.05 and full core audit

Verified [PR #16](https://github.com/ymmiah/OpenSecGate/pull/16) merged at
`4dccee89f706c27dcd4769cd263bbd18db9f3cd5` with passing post-merge
[CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979162) and
[scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51337979158).
A clean checkout reproduced all 544 baseline tests on Python 3.12.16.

Stage 4 defined a versioned, validated and immutable `policy.yml`. The
severity baseline, context contributions, score thresholds and fixed safety
rules are explicit. The decision engine retains the original finding order,
records raw and clamped scores and exposes reason codes. Known KEV and
application-secret location require BLOCK independently of score. A failure or
inconsistent report blocks the gate. Unknown applicable evidence cannot
silently reduce risk.

The first independent integration test run identified 23 failures: the new
validator did not recognise three valid Stage 3 import-context reason codes.
The validator was aligned with the actual producer and the independent suite
passed. Further adversarial review reproduced contradictory CVE evidence,
cross-ecosystem resolver evidence producing a development discount, conflicting
production/development evidence for an identical package occurrence and
ambient Decimal precision affecting EPSS points. Rejected contradictory
evidence, enforced exact source binding and used exact rational arithmetic over
the normalised EPSS probability.

The review expanded to all previous core stages. Reproduced malformed scanner
reports that looked clean, special-file reads that could block, contradictory
npm scope flags, incompatible pip resolver/environment metadata, malformed
source mappings, snapshot timestamp overflow and incomplete workflow declarations
that concealed known risk. The [full core audit](CORE_AUDIT.md) records the
reproductions, targeted corrections and tests. The scanner setup also initially
failed when Semgrep tried to write its default configuration under a read-only
home; isolated scanner state and restricted inherited environment corrected
that problem without weakening isolation. The pinned wheel and extracted
native binaries gained independent project hashes checked before execution.

**Local verification:** 998 tests passed on each Python 3.11.18 and 3.15.3,
no failures or skips, Ruff and dependency consistency passed, and the complete
six-scenario decision replay was byte-identical. The 454 new tests include
3,024 finite-domain score combinations within ten parameterised tests. Both
fixed overrides BLOCK below the numeric threshold (60 and 40). Invalid
policy and missing scanner cases BLOCK despite zero findings. The four
pinned scanners were installed and exercised on synthetic input; fresh
combined evidence contained 13 findings. Official latest tags still matched
all four pins. [Development verification record](evidence/stage-4-verification.json)
· [Decision replay](evidence/stage-4-decision-replay.json)
· [Decision specification](DECISION_ENGINE.md).

No held-out research labels were used, no empirical claim has been made and
the CLI / final GitHub Action remains Stage 5. Stage 4.06 review and merge are
still outstanding.

## Logbook update format

New dated entries should record the **stage**, **work completed**, **decisions and reasons**, **problems or limitations**, **tests and evidence**, and **next steps**. Only confirmed results should be marked as complete. Review and update the [development and deployment checklist](DEPLOYMENT_CHECKLIST.md) alongside each meaningful verified logbook update, with evidence links and the next task. Where a task continues over several days, record the progress without describing it as finished.



## 29 December 2026 — Stage 1–4 acceptance follow-up

The initial PR #18 hosted checks passed. A second acceptance pass verified the recurring Dependabot and scanner-monitor runs, repeated the 998-test baseline on Python 3.12.16, and confirmed a controlled single-test failure stops shared CI with exit 1. Four hash seeds reproduced both complete replays. Two new acceptance tests pin reviewed development replay output. Main is still unprotected; repository owner configuration and a hosted negative merge test remain open. No merge or Stage 5 work performed.


## 29 December 2026 — Stage 5 integration and branch enforcement

PR #18 merged; main 333d355 passed 1,000 tests on each Python version and scanner readiness. Required main checks were enabled with no administrator bypass; disposable PR #19 verified both required checks failed exactly one intentional test and the merge button was disabled. It was closed unmerged. Stage 5 adds hash-checked stored replay, bounded authorised static scanner recovery/failure handling, explicitly paired context snapshots, safe reporting, CLI exit codes and a composite Action. Local offline OSV database absence produced PARTIAL/BLOCK, not a false clean result. See [Stage 5 integration](STAGE_5_INTEGRATION.md) and the acceptance evidence. Stage 6 benchmark remains untouched.


## 29 December 2026 — approved synthetic online advisory acceptance and user guide

Explicit permission was given for the public synthetic dependency lookup only. Initial actual online OSV processes exited 127; both scans correctly blocked, even the zero-finding clean fixture. Review found standard proxy/TLS transport had been stripped from the isolated environment. The narrow correction passes validated non-credential operator transport settings only to OSV when online access is explicitly enabled. Eight additional regressions verify the online-only isolation and rejected malformed/credential-bearing proxies. The same fixtures then returned successful four-scanner PASS (zero findings) and BLOCK (ten findings, five from OSV). The original policy and research benchmark were unchanged. Actual normalised outputs, provenance, digests and two additional genuine screenshots are preserved; the beginner [user guide](USER_GUIDE.md) separates reproduction from developer evidence. [Live record](evidence/stage-5-live-advisory/verification.json). No private project data, dependency installation or external hosted consumer was involved.


## 29 December 2026 — actual GitHub Actions and Jenkins comparison

The optional extension uses a reviewed Jenkinsfile and independent installed CLI with the same verifier. A disposable Jenkins LTS 2.580.3 controller running Python 3.11.18 executed 18 real builds across four controller attempts. Reproduced the first-build parameter mapping defect and corrected explicit environment mapping; later found date-bearing report differences from unmatched evidence dates. The final matched-date controller produced five genuine job results: PASS/SUCCESS; WARN/UNSTABLE; policy BLOCK/FAILURE; invalid BLOCK/FAILURE; actual incomplete offline static scan BLOCK/FAILURE. Compared the downloaded hosted GitHub Actions artifact and actual Jenkins verified report archive: 30/30 output hashes and 5/5 completion markers matched. Both original provider archives, controller API statuses, sanitised console lines, fixture hashes and screenshots preserved. No new online query, live target, provider switching or research benchmark change. See [pipeline comparison](PIPELINE_COMPARISON.md) and [Jenkins user guide](JENKINS_GUIDE.md).
