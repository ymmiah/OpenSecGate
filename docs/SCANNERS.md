# Scanner installation and readiness

**Stage 2.1 — PR #3 (initial implementation; verification pending).**

The supported scanner host is Ubuntu 24.04 / Linux x86-64 with Python 3.11.18. The application CI still tests Python 3.11.18 and 3.15.3 independently. Semgrep runs in its own virtual environment to avoid changing the application dependencies.

| Scanner | Pinned release | Source |
| --- | --- | --- |
| Semgrep CE | 1.189.0 | [PyPI](https://pypi.org/project/semgrep/1.189.0/) |
| OSV-Scanner | 2.7.1 | [Release](https://github.com/google/osv-scanner/releases/tag/v2.7.1) |
| Gitleaks | 8.30.1 | [Release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) |
| zizmor | 1.33.1 | [Release](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) |

The latest GitHub release tags were checked on 10 December 2026. The JSON manifest in `config/scanner-versions.json` contains the native release asset names and SHA-256 digests returned by the official GitHub release API. Native downloads must match the pinned digests before executable files are copied out of archives. The Semgrep wheel is checked against the version-specific official PyPI metadata before installation; this is not independent signature/attestation verification or a complete transitive hash lock. Its dependency environment is recorded for each run.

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
- Each executable rejects an invalid option. This does not yet test adapter-level failure handling.

Only summary results, versions, install digests and the Semgrep package environment are retained. The workflow must fail if a version, integrity check or expected smoke result fails. Successful smoke tests are not evidence of adapter integration or security-gate effectiveness.

## Release maintenance

The workflow checks official latest release tags on changes to scanner configuration or scripts, manually, and on a Monday 09:00 UTC schedule once merged to main. A differing tag fails the review step; update pins and digests in a reviewed PR after compatibility tests. No unreviewed automatic upgrade or merge is performed. Existing Dependabot does not track these external binaries. The first scheduled execution remains unverified.

## Upstream documentation

- [Semgrep CE](https://semgrep.dev/products/community-edition/)
- [OSV-Scanner usage](https://google.github.io/osv-scanner/usage/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [zizmor usage](https://docs.zizmor.sh/usage/)
