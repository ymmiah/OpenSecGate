# Scanner installation and readiness

**Stage 2.1 merged in PR #3. Stage 2.2 and scanner pin updates are tracked in [PR #5](https://github.com/ymmiah/OpenSecGate/pull/5).**

The supported scanner host is Ubuntu 24.04 / Linux x86-64 with Python 3.11.18. The application CI still tests Python 3.11.18 and 3.15.3 independently. Semgrep runs in its own virtual environment to avoid changing the application dependencies.

| Scanner | Pinned release | Source |
| --- | --- | --- |
| Semgrep CE | 1.190.0 | [PyPI](https://pypi.org/project/semgrep/1.190.0/) |
| OSV-Scanner | 2.8.1 | [Release](https://github.com/google/osv-scanner/releases/tag/v2.8.1) |
| Gitleaks | 8.30.1 | [Release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) |
| zizmor | 1.34.0 | [Release](https://github.com/zizmorcore/zizmor/releases/tag/v1.34.0) |

The latest GitHub release tags were checked on 23 December 2026. The JSON manifest in `config/scanner-versions.json` contains the native release asset names and SHA-256 digests returned by the official GitHub release API. Native downloads must match the pinned digests before executable files are copied out of archives. On 29 December 2026 the verified Linux x86-64 Semgrep wheel digest and the extracted Gitleaks/zizmor binary digests were added to the committed pin manifest. The installer now checks the Semgrep wheel against both the project pin and version-specific official PyPI metadata. The native binary digests are checked again before execution. These checks are not independent signature/attestation verification or a complete transitive hash lock. Its dependency environment is recorded for each run.

![Scanner readiness workflow: release pins, integrity checks, synthetic smoke tests and release review](diagrams/09-scanner-readiness.png)

[Edit diagram in FigJam](https://www.figma.com/board/gpo6Ebm11HVe90kd3UsLsP)

## Verified results

[Scanner run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829) passed on commit [5e09334](https://github.com/ymmiah/OpenSecGate/commit/5e093347f036d9965f48bc47e749fb92458ba12a). All four pinned releases installed and their executable versions matched. Semgrep detected the synthetic rule, OSV returned public advisory evidence, Gitleaks detected the synthetic marker and zizmor returned an offline audit finding. All four invalid-option tests produced nonzero exits with CLI usage diagnostics (2, 127, 126 and 2 respectively). The upstream release comparison confirmed all four pins were current, and the scanner-readiness artefact uploaded successfully. [Development CI #23](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570767) passed Ruff and 73 tests on each Python version. [Run #4](https://github.com/ymmiah/OpenSecGate/actions/runs/48537228373) had passed smoke checks but encountered an unauthenticated GitHub API rate limit; a step-scoped read-only token was introduced for release comparisons only. No scanner process receives this token from that step. PR #3 merged on 10 December 2026. The first actual scheduled execution succeeded on [15 December](https://github.com/ymmiah/OpenSecGate/actions/runs/49478278324).

## Scanner update review — 23 December 2026

[Run #11](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032641) passed installation, all four scanner smoke checks and the Semgrep adapter check. The upstream comparison detected two newer versions.

- [Semgrep 1.190.0](https://github.com/semgrep/semgrep/releases/tag/v1.190.0): release notes describe parser and analysis changes. The PyPI wheel SHA-256 matched version-specific PyPI metadata, and fresh strict positive/clean scans produced identical normalised adapter outcomes to 1.189.0.
- [OSV-Scanner 2.8.0](https://github.com/google/osv-scanner/releases/tag/v2.8.0) and [2.8.1](https://github.com/google/osv-scanner/releases/tag/v2.8.1): release notes describe extraction, matching, reporting and malformed-input fixes. The 2.8.1 Linux amd64 binary matched the official release digest; execution on the synthetic requests lockfile returned advisories with exit code 1 as expected.
- Gitleaks and zizmor pins and digests remain unchanged.
- The 129-test regression suite and pinned Ruff passed locally. The existing GitHub workflow repeats the verified installation, scanner checks and upstream release comparison on the updated manifest.

No changes were made to the release-monitoring enforcement or the planned research baseline. The existing fixtures generated with Semgrep 1.189.0 are retained for regression testing.

## Core audit — 29 December 2026

All scanner versions remain unchanged. The validated manifest rejects malformed
or duplicate pin fields, non-official repository names, unsafe asset names,
invalid digests and version formats. Downloads are bounded. The scanner
subprocesses use a dedicated ignored `.scanner-tools/state` home, configuration
and cache directory with a restricted environment, avoiding inherited AI/API
keys and personal scanner settings. This also resolves the read-only home
startup failure observed when Semgrep attempted to create its default settings.

The pinned tools were installed, the verified versions matched, all four
synthetic positive/negative checks passed, the individual adapter smoke tests
passed and the fresh combined report contained 13 normalised findings
(Semgrep 1, OSV 9, Gitleaks 1, zizmor 2). The official latest release tags
matched all four existing version pins. See [core audit](CORE_AUDIT.md).
These are development checks, not the held-out research benchmark.

## Run locally on a supported Linux host

```bash
bash scripts/install-scanners.sh
bash scripts/check-scanners.sh
python scripts/scanner_tools.py monitor
```

The scripts install inside the ignored .scanner-tools directory without sudo. Use an isolated Linux CI agent; Windows native installation and Jenkins execution are not yet supported or verified.

## Smoke tests

- Semgrep uses a local synthetic rule and harmless Python fixture, with telemetry disabled.
- OSV-Scanner queries public advisory data for an intentionally old package in a temporary requirements file. The dependency is never installed or executed. The result depends on network availability and the current advisory database.
- Gitleaks checks a non-secret synthetic marker using a custom rule and redaction. Raw temporary reports are discarded.
- zizmor scans a temporary workflow in offline mode; the workflow is data only and never runs.
- Each executable rejects an invalid option. These basic checks are followed by separate adapter-level positive, clean and failure checks.

Only summary results, versions, install digests and the Semgrep package environment are retained. The workflow must fail if a version, integrity check or expected smoke result fails. Successful smoke tests are not evidence of adapter integration or security-gate effectiveness.

## Release maintenance

The workflow checks official latest release tags on changes to scanner configuration or scripts, manually, and on a Monday 09:00 UTC schedule once merged to main. A differing tag fails the review step; update pins and digests in a reviewed PR after compatibility tests. No unreviewed automatic upgrade or merge is performed. Existing Dependabot does not track these external binaries. The 21 December scheduled run detected newer release tags and failed as intended; the 28 December scheduled run succeeded after review. [Acceptance record](STAGE_4_ACCEPTANCE.md).

## Upstream documentation

- [Semgrep CE](https://semgrep.dev/products/community-edition/)
- [OSV-Scanner usage](https://google.github.io/osv-scanner/usage/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [zizmor usage](https://docs.zizmor.sh/usage/)

