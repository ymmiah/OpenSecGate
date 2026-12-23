# Stage 3.02 — Production and development dependencies

This signal shows whether the reported package version appears in a production dependency resolution or only in development. Each result keeps the original finding ID and names the evidence that supports the classification.

| Synthetic package | npm | PyPI | Meaning |
| --- | --- | --- | --- |
| example-runtime 1.0.0 | PRODUCTION | PRODUCTION | Present in the runtime installation and available in development too. |
| example-test 1.0.0 | DEVELOPMENT | DEVELOPMENT | Requested for development and absent from the production resolution. |
| example-helper 1.0.0 | DEVELOPMENT | DEVELOPMENT | Pulled in by the test package. |
| Package with insufficient evidence | UNKNOWN | UNKNOWN | The installation scope could not be established. |

## How it works

- **npm lockfile v2 or v3.** An exact package version marked `dev: true` is development-only. An entry on a non-development path counts as production, including optional production paths and `devOptional` entries. If an exact version appears in multiple slots, any production entry takes precedence. A different version is evaluated independently. Workspaces and linked entries are outside the supported single-project format.
- **pip installation report v1.** The production report provides positive evidence for every exact version listed. A version found only in the development report receives the development classification when both complete reports describe the same target environment. If the production report is missing or invalid, development is unknown. When environments differ, independently supported production entries remain classified and development-only candidates return unknown.
- **Evidence pairing.** Supply the reports for the same project revision, OSV source, target environment and installation settings. For pip, generate each full resolution from the matching production or development inputs on the target interpreter. Use `--ignore-installed` so an existing environment does not hide packages. Each label describes dependency resolution for the supplied inputs. An optional package can still be omitted by deployment settings.

## Use with scanner findings

```python
from opensecgate.dependency_context import PipScopeReports, classify_dependency_scopes

scopes = classify_dependency_scopes(
    combined_report.findings,
    npm_lockfiles={"web/package-lock.json": "evidence/package-lock.json"},
    pip_reports={
        "api/requirements.txt": PipScopeReports(
            production="evidence/production.json",
            development="evidence/development.json",
        )
    },
)
for item in scopes:
    print(item.to_dict())
```

Development scope and direct/transitive relationship are independent. In the example, the test package is direct and development-only. Its helper is transitive and development-only.

## Evidence and reproduction

The 23 December 2026 fixtures came from npm 11.21.3 and pip 26.3 using three local packages containing only metadata. The npm project declared the runtime package in `dependencies` and the test package in `devDependencies`. The test package declared the helper. The lockfile was generated with `npm install --package-lock-only --offline --ignore-scripts --no-audit --no-fund`. pip used these requests in an offline dry run with a directory of the synthetic wheels.

```bash
python -m pip --isolated --disable-pip-version-check install --dry-run --ignore-installed --no-index --only-binary=:all: --find-links ./wheels --report production.json example-runtime==1.0.0
python -m pip --isolated --disable-pip-version-check install --dry-run --ignore-installed --no-index --only-binary=:all: --find-links ./wheels --report development.json example-runtime==1.0.0 example-test==1.0.0
```

The saved fixtures omit download locations, npm integrity values and machine-specific platform release details. Re-run the supported cases directly from the checked-in reports.

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_dependency_scope.py
python -m pytest -q
```

All 470 local tests passed on Python 3.12.16, including 13 new cases. These cases cover both resolver captures, multiple installed versions, optional dependencies, mismatched Python environments, missing production evidence and isolation by OSV source.

[Classifier](../src/opensecgate/dependency_context.py) · [Tests](../tests/test_dependency_scope.py) · [Fixtures](../tests/fixtures/dependency_scope) · [npm lockfile format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/) · [pip installation report format](https://pip.pypa.io/en/stable/reference/installation-report/)
