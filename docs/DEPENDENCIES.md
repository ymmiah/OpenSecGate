# Dependency versions

Development pins reviewed on 10 December 2026. Scanner pins rechecked against official releases on 23 and 29 December 2026; version pins unchanged on 29 December. The manifest now also pins the verified Semgrep wheel and native executable digests.

Python 3.11 remains the research baseline specified in the interim report. The development workflow also checks the current stable Python 3.15 release. Code will remain compatible with Python 3.11. Compatibility is assessed through the CI results, not inferred solely from the package version. Both Python 3.11.18 and 3.15.3 passed installation, dependency consistency, Ruff and the same two smoke tests in [CI run #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340).

## Development environment

| Tool | Version | Source |
| --- | --- | --- |
| Python (baseline) | 3.11.18 | [Python.org](https://www.python.org/downloads/release/python-31118/) |
| Python (latest stable) | 3.15.3 | [Python.org](https://www.python.org/downloads/release/python-3153/) |
| pip | 26.3.1 | [PyPI](https://pypi.org/project/pip/26.3.1/) |
| setuptools | 84.2.1 | [PyPI](https://pypi.org/project/setuptools/84.2.1/) |
| pytest | 9.2.0 | [PyPI](https://pypi.org/project/pytest/9.2.0/) |
| Ruff | 0.17.7 | [PyPI](https://pypi.org/project/ruff/0.17.7/) |
| PyYAML | 6.0.5 | [PyPI](https://pypi.org/project/PyYAML/6.0.5/) · Required for workflow evidence and strict policy validation |
| actions/checkout | v7.0.1 | [GitHub](https://github.com/actions/checkout/releases/tag/v7.0.1) |
| actions/setup-python | v7.1.0 | [GitHub](https://github.com/actions/setup-python/releases/tag/v7.1.0) |
| actions/upload-artifact | v7.0.2 | [GitHub](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) |

GitHub Actions are pinned by full commit SHA. The direct Python development dependencies and build backend are pinned; transitive dependencies are recorded at each CI run but are not yet fully locked. Ubuntu 24.04 is the selected runner image, rather than a floating ubuntu-latest label.

## Planned integrations

The four scanner versions were rechecked and installed in the PR #3 readiness workflow. Positive and negative synthetic tests and upstream release comparison passed in [scanner run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829). PR #3 merged on 10 December 2026. PR #5 updates the Semgrep and OSV-Scanner pins following the release comparison in run #11; see [scanner update review](SCANNERS.md#scanner-update-review--23-december-2026). The first actual scheduled execution remains to be confirmed. The remaining candidate dependencies are not installed. See [SCANNERS.md](SCANNERS.md) for installation details.

| Tool | Version | Source |
| --- | --- | --- |
| Semgrep | v1.190.0 | [GitHub](https://github.com/semgrep/semgrep/releases/tag/v1.190.0) |
| OSV-Scanner | v2.8.1 | [GitHub](https://github.com/google/osv-scanner/releases/tag/v2.8.1) |
| Gitleaks | v8.30.1 | [GitHub](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) |
| zizmor | v1.34.0 | [GitHub](https://github.com/zizmorcore/zizmor/releases/tag/v1.34.0) |
| pytest-cov | 7.1.0 | [PyPI](https://pypi.org/project/pytest-cov/7.1.0/) |
| build | 1.6.1 | [PyPI](https://pypi.org/project/build/1.6.1/) |
| Jenkins | 2.580.3 LTS | [Jenkins](https://www.jenkins.io/download/) |

Jenkins is a later extension. The weekly Jenkins release is 2.594; the LTS line is preferred for this project's testing infrastructure.

## Update approach

Review upstream releases regularly. Test updates against the research baseline and current Python release before adopting them. Preserve the exact versions, fixtures and policy used for the formal evaluation. Changes after the code freeze must not silently alter benchmark results.

## Dependency update pull requests

Dependabot is configured in `.github/dependabot.yml` to check Python package manifests and GitHub Actions every Monday at 09:00 UK time and group available version updates across both ecosystems into one pull request. Changes remain subject to CI and review. Security updates may follow separate GitHub processes. Python interpreter releases, the pip bootstrap pin in the workflow, and external scanner binaries require explicit version review. PR #3 adds a pinned manifest and weekly release check without automatic upgrades. Do not automatically change the research baseline or the frozen evaluation environment.

## Verified activation — 10 December 2026

[PR #1](https://github.com/ymmiah/OpenSecGate/pull/1) is merged. Four initial Dependabot jobs completed successfully. The grouped [Python package](https://github.com/ymmiah/OpenSecGate/actions/runs/48517488990) and [GitHub Actions](https://github.com/ymmiah/OpenSecGate/actions/runs/48517489365) logs reported no eligible updates for the monitored dependencies. No new dependency PR was needed. The weekly schedule is active in the default-branch configuration, but the first scheduled Monday execution is still to be verified on or after 14 December 2026. This does not imply that planned external scanners have been installed or tested.

