# Stage 3.01 — Direct and transitive dependencies

A direct dependency is requested by the project. A transitive dependency is brought in through another package. OpenSecGate joins each OSV finding to resolver evidence using its source file, ecosystem, package name and version. The result keeps the original finding ID so a reviewer can trace the classification.

## Worked example

The synthetic project requests `example-ui 1.0.0`. That package brings in `example-format 1.0.0`. The tests use resolver output from two local, metadata-only packages.

| Evidence | Package | Result | Reason |
| --- | --- | --- | --- |
| npm lockfile | example-ui | DIRECT | Its installed slot is declared at the lockfile root. |
| npm lockfile | example-format | TRANSITIVE | The package is resolved in the lockfile and its slot is outside the root declarations. |
| pip report | Example-UI | DIRECT | pip marks it as requested. |
| pip report | Example-Format | TRANSITIVE | pip resolved it with `requested=false`. |
| No matching resolver evidence | Either package | UNKNOWN | OpenSecGate cannot verify the relationship for the reported version. |

## Method and scope

- **npm** reads the `packages` map in lockfile versions 2 and 3. A matching version is direct when it occupies a root slot declared under `dependencies`, `devDependencies`, `optionalDependencies` or `peerDependencies`. For example, an older matching copy nested under another package stays transitive when the project declares a newer version. A finding with the same version in several slots is direct if one matching slot is directly declared. Aliases are matched by package name and traced to their install slot. Workspaces and linked npm packages return `UNKNOWN` in this first implementation.
- **PyPI** uses a pip installation report version 1. The report must come from the top-level requirements for the same resolution scope and target environment. `requested` describes whether a requirement was explicitly supplied. `is_direct` describes a direct URL. A flat frozen requirements file can supply every package explicitly, so use the original project requirements when capturing a report. Package names are matched case-insensitively with runs of hyphens, underscores and dots treated alike. Both ecosystems require the same version string.
- **Evidence pairing** is explicit. A caller maps each OSV source path to a matching local evidence file from the same project revision. The classifier reads only those files and only once per source within a call. Missing, unreadable, invalid and unsupported evidence returns `UNKNOWN` with a reason. Each returned record keeps only the finding ID, normalised source path, classification and reason. The caller is responsible for matching revisions and scope.

## Use with combined reports

```python
from opensecgate.dependency_context import classify_dependencies

context = classify_dependencies(
    combined_report.findings,
    npm_lockfiles={"package-lock.json": "evidence/package-lock.json"},
    pip_reports={"requirements.txt": "evidence/pip-report.json"},
)
for item in context:
    print(item.to_dict())
```

The output contains dependency context in finding order. The original finding records and scanner outcomes are preserved.

## Verification

On 23 December 2026, npm 11.21.3 produced a v3 lockfile from two local package archives using `npm install --package-lock-only --offline --ignore-scripts --no-audit --no-fund`. The project requested only `example-ui`, and its package manifest declared `example-format`. pip 26.3 resolved the Python versions from two local wheels that contained only distribution metadata. It used `python -m pip --isolated --disable-pip-version-check install --dry-run --ignore-installed --no-index --only-binary=:all: --find-links <wheel-directory> --report <report.json> Example-UI==1.0.0`. No third-party packages were installed for either example. Local directories, download information and npm integrity metadata were removed from the saved fixtures.

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_dependency_context.py
python -m pytest -q
```

The 20 new cases cover both resolver outputs, nested versions, aliases, additional npm declarations, source pairing, invalid inputs and the existing OSV adapter. The complete local suite passed 457 tests on Python 3.12.16.

[Classifier](../src/opensecgate/dependency_context.py) · [Tests](../tests/test_dependency_context.py) · [Captured resolver examples](../tests/fixtures/dependency_context) · [npm lockfile format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/) · [pip installation report](https://pip.pypa.io/en/stable/reference/installation-report/) · [PyPI name normalisation](https://packaging.python.org/en/latest/specifications/name-normalization/)
