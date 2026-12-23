# OpenSecGate

**Design and Evaluation of an Open-Source Security Gate for CI/CD Pipelines Using Context-Aware Vulnerability Prioritisation**

OpenSecGate is being developed as a Python command-line tool and GitHub Action. Python 3.11 remains the research baseline, and the development environment is also tested on Python 3.15.3. It brings together findings from existing security scanners, adds project context and decides whether a CI/CD pipeline should continue or stop.

Most CI/CD security checks depend heavily on the severity reported by a scanner. This can be a problem because a high severity score does not always mean that a vulnerability can affect the project. At the same time, a lower-rated finding may still be dangerous when it involves an exposed secret or an unsafe workflow. OpenSecGate is designed to make these decisions more useful and easier to explain.

The aim is **not to create another vulnerability scanner**. OpenSecGate will use four open-source tools, normalise their findings and apply a policy that considers both severity and the context in which the problem was found.

[![OpenSecGate CI](https://github.com/ymmiah/OpenSecGate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ymmiah/OpenSecGate/actions/workflows/ci.yml)

> **Project status — 23 December 2026:** Stage 2.5 zizmor JSON-v1 adapter implemented and CI passed in [PR #8](https://github.com/ymmiah/OpenSecGate/pull/8). Semgrep, OSV-Scanner and Gitleaks merged in [PR #5](https://github.com/ymmiah/OpenSecGate/pull/5), [PR #6](https://github.com/ymmiah/OpenSecGate/pull/6) and [PR #7](https://github.com/ymmiah/OpenSecGate/pull/7). See [zizmor adapter documentation](docs/ZIZMOR_ADAPTER.md).

**[Development and deployment checklist](docs/DEPLOYMENT_CHECKLIST.md)** — completed tasks, current work and the remaining sequence.

## Development progress at a glance

*The following figure records the earlier CI foundation milestone; the latest schema results are shown below.*

![Development progress: successful CI and Dependabot activation, with weekly verification and finding schema pending](docs/diagrams/01-development-progress.png)

[Edit diagram in FigJam](https://www.figma.com/board/0sfbtAJ0MBCXz1sHG8OWRh)

Green indicates verified work; amber indicates outstanding work; grey-blue indicates the proposed design. The development environment is operational, but the security-gate implementation is still planned.

## Current development results

| Check | Verified result |
| --- | --- |
| Python 3.15.3 | Passed — current compatibility environment |
| Python 3.11.18 | Passed — original research baseline |
| Package installation, Ruff and dependency consistency | Passed on both Python versions |
| Unit tests | 355 passed per Python version in PR #8 (CI #35) |
| Development CI | Ten successful runs as at the 10 December checklist review |
| Initial Dependabot jobs | Four successful jobs; no eligible version updates found |
| Dependency update schedule | Every Monday at 09:00 Europe/London; first weekly run due 14 December 2026 |
| PR #1 | Merged; post-merge CI passed |

The [dual-version CI result](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340), [latest reviewed development CI result](https://github.com/ymmiah/OpenSecGate/actions/runs/48529581454) and [merged dependency configuration PR](https://github.com/ymmiah/OpenSecGate/pull/1) provide the supporting evidence. The [schema CI run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829) verifies the v1 model on both Python versions. The combined integration, context signals, decision engine and final OpenSecGate GitHub Action remain unimplemented. The model was merged in PR #2; [post-merge CI #17](https://github.com/ymmiah/OpenSecGate/actions/runs/48535735578) passed.

## Development logbook

Development progress, decisions, testing evidence and next steps are recorded in the [OpenSecGate Development Logbook](docs/LOGBOOK.md). Each entry is dated and distinguishes completed work from planned work. The [implementation and troubleshooting record](docs/IMPLEMENTATION_RECORD.md) links code, methods, real errors, fixes and saved evidence.

The [project diagrams](docs/DIAGRAMS.md) explain the working CI pipeline, Dependabot, planned security-gate architecture, six-stage roadmap, future Jenkins compatibility and PRISMA-inspired literature-selection process. The [dependency register](docs/DEPENDENCIES.md) records the versions and upstream sources.

## How OpenSecGate will work

The design has two main layers:

1. **Evidence layer.** Existing scanners check source code, dependencies, exposed secrets and GitHub Actions workflows.
2. **Decision layer.** OpenSecGate converts their output into one finding format, adds six context signals and uses the weights and thresholds in `policy.yml` to decide what should happen to the build.

![Planned OpenSecGate architecture: four scanners, normalised findings, context, policy and PASS WARN BLOCK decisions](docs/diagrams/02-system-architecture.png)

[Edit diagram in FigJam](https://www.figma.com/board/cJywXBnZ9DgaljKaTJTHI3)

The planned outputs are a written reason for each decision, a pull-request summary, an HTML report and SARIF findings for GitHub's Security tab. These are development targets, not features available in the current repository.

## Six context signals

OpenSecGate will consider the following signals where they are relevant to a finding.

| Context signal | What it checks |
| --- | --- |
| Direct or transitive | Is a dependency declared by the project, or brought in by another package? |
| Production or development | Is the dependency used in the released application or only for development and testing? |
| Imported in code | Does the source code import the affected package? |
| Known exploitation | Is the vulnerability in CISA's Known Exploited Vulnerabilities (KEV) catalogue, and what does EPSS indicate? |
| Secret location | Is a detected secret in live code or in a test fixture? |
| Workflow privilege | Does a workflow use write permissions, risky triggers or unpinned actions? |

These signals provide practical approximations to some of the questions raised by full reachability and exploitability analysis. They are not a replacement for full reachability analysis.

### Decisions and safety rule

The policy file will contain the weights and thresholds used to return **PASS**, **WARN** or **BLOCK**, along with an explanation.

A fixed safety rule will take priority over the weighted score: **a KEV-listed vulnerability or a live secret must result in BLOCK**. A failed scanner, unreadable report or failed policy evaluation must not be treated as a clean PASS.

## Project scope

The initial version will support:

- JavaScript projects using npm and Python projects using PyPI.
- GitHub Actions as the CI/CD platform.
- Findings from Semgrep, OSV-Scanner, Gitleaks and zizmor.
- Rule-based decisions using a configuration file.

The project will not develop new vulnerability detection methods, provide a web interface, use machine learning or large language models, perform full reachability analysis, support other CI platforms or automatically fix vulnerabilities.

## Development requirements

### Tools needed for the first stage

| Tool | Current configuration | Purpose |
| --- | --- | --- |
| Python | 3.15.3 and 3.11.18 | Current compatibility environment and research baseline |
| Git | Local installation | Version control |
| `venv` | Included with Python | Isolated development environment |
| pip | 26.3.1 | Package installation |
| setuptools | 84.2.1 | Package build backend |
| pytest | 9.2.0 | Unit and integration testing |
| Ruff | 0.17.6 | Python linting |
| actions/checkout | v7.0.1 | Repository checkout |
| actions/setup-python | v7.1.0 | CI Python setup |
| actions/upload-artifact | v7.0.2 | CI evidence collection |

These are the configured versions at the time of review. GitHub Actions are pinned by full commit SHA. Direct Python development dependencies are pinned, while transitive dependencies are recorded in CI and are not yet fully locked.

Python's built-in `json`, `pathlib`, `dataclasses` and `typing` modules are sufficient for the first SARIF-reading stage. **No third-party runtime dependency is required just to read a SARIF JSON file.**

The package configuration and setuptools backend are already defined in `pyproject.toml`. Further dependencies will be introduced when their features are developed, including PyYAML for reading `policy.yml` safely. All four scanners are installed and verified on a Linux CI host in PR #3. Semgrep, OSV and Gitleaks adapters are merged; zizmor is implemented and locally verified. The [dependency register](docs/DEPENDENCIES.md#planned-integrations) lists their reviewed releases.

### Local setup

Install Git and either Python 3.15.3 or Python 3.11.18 first. The examples below use Python 3.15 for development. For the research baseline, use Python 3.11 instead. These commands install the current development package, not a finished security gate.

**Linux and macOS**

```bash
git clone https://github.com/ymmiah/OpenSecGate.git
cd OpenSecGate
python3.15 -m venv .venv
source .venv/bin/activate
python -m pip install pip==26.3.1
python -m pip install -e ".[dev]"
python --version
```

**Windows PowerShell**

```powershell
git clone https://github.com/ymmiah/OpenSecGate.git
cd OpenSecGate
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install pip==26.3.1
python -m pip install -e ".[dev]"
python --version
```

For the original research environment, replace `python3.15` with `python3.11` on Linux/macOS, or `py -3.15` with `py -3.11` on Windows. The exact CI versions are Python **3.15.3** and **3.11.18**. The package retains Python 3.11-compatible syntax; intermediate Python versions are not currently covered by the CI matrix. The virtual environment (`.venv/`) is excluded from version control by `.gitignore`.

The [dependency version register](docs/DEPENDENCIES.md) records the current release sources and planned scanner versions. Direct development dependencies and the build backend are pinned; CI records the resolved environment for each Python version.

## Development CI workflow

![Implemented development CI: Python 3.15.3 and 3.11.18, dependency checks, Ruff, pytest and evidence](docs/diagrams/03-development-ci.png)

[Edit diagram in FigJam](https://www.figma.com/board/7wQXM5dohn2pDKLPmJS0hn)

Both Python environments run the same installation, linting and smoke-test checks. Evidence is uploaded when available, including on a failed job. This is the working development pipeline, not the final security-gate GitHub Action.

## Run the development checks

After activating the virtual environment and installing the development dependencies:

```bash
python --version
python -m pip check
python -m ruff check .
python -m pytest -v
```

On Linux, macOS or Git Bash with the environment activated, the same shared checks used in CI can be run with `bash scripts/ci.sh`. On Windows PowerShell, the individual Python commands above can be used directly.

### GitHub Actions evidence from Windows

With [GitHub CLI](https://cli.github.com/) installed and authenticated:

```powershell
gh run list --repo ymmiah/OpenSecGate --workflow ci.yml
gh run view 48516456340 --repo ymmiah/OpenSecGate
gh run view 48516456340 --repo ymmiah/OpenSecGate --log
gh run download 48516456340 --repo ymmiah/OpenSecGate -n ci-evidence-3.15.3 -D reports
Get-Content reports\junit.xml
```

The CI workflow runs on pushes to `main`, pull requests targeting `main` and manual execution. Its shared script records the commit, installed dependencies and JUnit test results. The workflow uses read-only repository permissions. Generated evidence is retained for 14 days.

### Dependency maintenance

![Dependabot lifecycle: scheduled checks, grouped update pull requests and authorised review](docs/diagrams/04-dependabot-lifecycle.png)

[Edit diagram in FigJam](https://www.figma.com/board/KRf2rBX2mlVgddmC9Iq7LP)

Dependabot is configured in `.github/dependabot.yml` and groups eligible Python package and GitHub Actions version updates into a weekly pull request. The initial jobs completed successfully after PR #1 was merged. The first scheduled weekly execution is not yet verified. Updates must be reviewed and tested before merging; automatic merging is not configured. Python interpreter versions and external scanner binaries require separate review.

### Future Jenkins compatibility

![Future Jenkins handover using the same commit and shared testing script](docs/diagrams/05-jenkins-handover.png)

[Edit diagram in FigJam](https://www.figma.com/board/Y81Zs08XMbOVNYKtuwxnQ4)

Jenkins is a future compatibility extension. The current shared CI script can be reused on a suitable Jenkins agent, but the Jenkins pipeline, switching procedure and required merge checks have not yet been implemented.

## Common finding schema v1

![Finding schema v1: field validation, canonical SHA-256 identity, explicit scan outcomes and future adapter integration](docs/diagrams/08-finding-schema.png)

[Edit schema diagram in FigJam](https://www.figma.com/board/uncsyabNnkDYKy5TcTi247) · [Exact field and identity contract](docs/FINDING_SCHEMA.md)

The v1 implementation uses a fixed-order canonical JSON array and SHA-256 to derive identifiers. Validated evidence and explicit scan outcomes are separate from future policy decisions. The model uses no additional runtime dependency. Both Python CI jobs passed 73 tests.

## Scanner readiness

![Scanner readiness workflow: release pins, integrity checks, synthetic smoke tests and release review](docs/diagrams/09-scanner-readiness.png)

[Edit diagram in FigJam](https://www.figma.com/board/gpo6Ebm11HVe90kd3UsLsP) · [Scanner setup and verification](docs/SCANNERS.md)

The pinned scanner versions in PR #5 are 1.190.0 (Semgrep), 2.8.1 (OSV-Scanner), 8.30.1 (Gitleaks) and 1.33.1 (zizmor). Initial scanner readiness passed in [run #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829), and PR #3 merged. [Run #11](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032641) passed the adapter smoke check and flagged newer scanner releases. See the [scanner update review](docs/SCANNERS.md#scanner-update-review--23-december-2026). The scanner host is Linux x86-64 with Python 3.11.18; application tests still cover both Python versions.

## Stage 2.2 — Semgrep SARIF adapter

The v1 schema is merged. The Semgrep adapter in PR #5 reads saved **Semgrep SARIF 2.1.0** output and converts its results into the common format. See [adapter documentation](docs/SEMGREP_ADAPTER.md) for the mapping, outcomes, verification and limitations.

SARIF is a JSON-based format. The fields needed at this stage include `version`, `runs`, `results`, `ruleId`, `message`, `level` and any available file locations or rule metadata. Some details are optional, so missing locations and other optional fields must be handled without inventing information.

The [v1 finding contract](docs/FINDING_SCHEMA.md) defines 15 wire fields, strict validation, a versioned identifier and separate scan outcomes.

### Initial test cases

The adapter will be checked against:

- A valid SARIF report with one finding.
- A valid report with no findings.
- Several findings across more than one run.
- Missing optional fields, such as a file location or line number.
- Invalid JSON, unsupported SARIF versions and malformed required data.
- Consistent mapping of scanner levels and rule metadata.

A valid report with no findings is different from a report that failed to load. The latter must return an error and must not be presented as a successful scan.

The existing development checks will also be used for the adapter when its tests have been written:

```bash
python -m pytest -q
python -m ruff check .
```

The model and package tests passed in [CI run #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829). No scanner integration or security decision tests have been completed yet.

### Current repository layout

```text
OpenSecGate/
├── .github/
│   ├── dependabot.yml
│   └── workflows/ci.yml
├── docs/
│   ├── SCANNERS.md
│   ├── FINDING_SCHEMA.md
│   ├── DEPLOYMENT_CHECKLIST.md
│   ├── DEPENDENCIES.md
│   ├── DIAGRAMS.md
│   └── LOGBOOK.md
├── scripts/ci.sh
├── src/opensecgate/
│   ├── __init__.py
│   ├── models.py
│   ├── exceptions.py
│   └── adapters/__init__.py
├── tests/
│   ├── test_setup.py
│   └── test_models.py
├── .gitignore
├── pyproject.toml
└── README.md
```

### Planned project layout

```text
OpenSecGate/
├── README.md
├── .gitignore
├── pyproject.toml
├── policy.yml
├── src/
│   └── opensecgate/
│       ├── __init__.py
│       ├── models.py
│       └── adapters/
│           ├── __init__.py
│           ├── semgrep.py
│           ├── osv.py
│           ├── gitleaks.py
│           └── zizmor.py
├── tests/
│   ├── fixtures/
│   └── test_semgrep_adapter.py
└── action.yml
```

The proposed layout above includes future application files. The current repository layout is shown separately so that planned modules are not mistaken for implemented features.

## Development roadmap

![Six-stage development roadmap, current Stage 1, code freeze and evaluation](docs/diagrams/06-development-roadmap.png)

[Edit diagram in FigJam](https://www.figma.com/board/GaNnnvwGbETc2FIVtMnW35)

| Stage | Work | Expected result | Status |
| --- | --- | --- | --- |
| 1. Setup and common format | Configure Python 3.11 and 3.15 CI, project packaging and tests; define the normalised finding schema | A consistent basis for the four adapters | Schema merged; infrastructure follow-up checks pending |
| 2. Scanner integration | Start with Semgrep SARIF, then add OSV-Scanner, Gitleaks and zizmor | One list of findings from all four scanners | Three adapters merged; zizmor locally verified |
| 3. Context enrichment | Add the six context signals | Findings contain relevant project context | Not started |
| 4. Decision engine | Read `policy.yml`, apply weights, thresholds and the fixed safety rule | Explainable PASS, WARN or BLOCK decisions | Not started |
| 5. GitHub Action | Add the CLI entry point, workflow integration and reporting | Version 1.0 usable in GitHub Actions | Not started |
| 6. Evaluation | Compare decisions with a severity-only gate | Evidence of strengths, limitations and pipeline overhead | Not started |

The interim project schedule sets **12 February 2027** as the planned code-freeze date, with evaluation to follow. The timetable may be revised if development or testing shows that a task needs more work.

## Literature review — PRISMA 2020-inspired outline

![PRISMA-inspired literature selection: 21 retained sources and unrecorded screening totals](docs/diagrams/07-prisma-literature.png)

[Edit diagram in FigJam](https://www.figma.com/board/fhBy1AUBFg6IK5YV4UMLw8)

The interim report records 21 retained sources: 14 peer-reviewed studies, two preprints and five standards or official sources. The original identification, duplicate-removal and screening totals are not supplied, so this is a PRISMA-inspired outline, not a complete PRISMA 2020 flow diagram. See the [research-method explanation and references](docs/DIAGRAMS.md#figure-7-literature-selection-process--prisma-2020-inspired-outline).

## Evaluation plan

OpenSecGate will be compared with a severity-only gate using **60 labelled test cases** across the four scanners. These will include **10 context traps** where context might appear to lower the risk even though the correct decision remains BLOCK.

Both gates will be tested on the same stored scanner findings, so the decision logic is the main difference. The evaluation will measure:

- Precision, recall and F1-score.
- The rate at which high-risk cases are missed.
- How decisions change when signal weights are adjusted by ±50%.
- What happens when one context signal is removed at a time.
- Additional pipeline time, measured across 5 to 10 public repositories.

The benchmark labels will be established before the gates are evaluated. A sample will also be independently labelled so agreement can be measured using Cohen's kappa.

The results may show that context-aware decisions improve prioritisation, but that is something the project must **test rather than assume**.

## Security and handling of findings

The project will use publicly available code and saved scanner reports for testing. It will not probe systems without permission. Test fixtures must not contain real secrets or unnecessary personal data.

Scanner tools and their output formats may change. Their versions and test reports will therefore be recorded so results can be reproduced. GitHub Actions permissions will be kept to the minimum needed, with any SARIF upload permission granted only where required.

## Technical references

- [SARIF 2.1.0 specification — OASIS](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [Semgrep — local and CLI scans](https://semgrep.dev/docs/category/local-and-cli-scans)
- [GitHub Actions documentation](https://docs.github.com/en/actions)
- [Uploading SARIF files to GitHub code scanning](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
- [Python Packaging User Guide](https://packaging.python.org/en/latest/guides/writing-pyproject-toml/)
- [pytest documentation](https://docs.pytest.org/)
- [Ruff documentation](https://docs.astral.sh/ruff/)

---

**Current status:** Stage 2.5 — zizmor adapter locally verified; combined scanner integration follows after CI verification.

