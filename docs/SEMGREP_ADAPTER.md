# Stage 2.2 — Semgrep adapter

**Purpose:** translate a saved Semgrep Community Edition report into the existing v1 finding model. The adapter does not decide whether a build should pass or be blocked.

## How it works

1. Run the pinned Semgrep version (1.190.0) from the intended repository root with a known ruleset.
2. Read the SARIF 2.1.0 report and actual process exit code.
3. Validate the report and normalise each supported result.
4. Return findings and an explicit scan outcome for future context analysis.

## Mapping

| Semgrep SARIF field | Normalised field |
| --- | --- |
| tool.driver.name (Semgrep OSS or Semgrep) | scanner = semgrep |
| result.ruleId (or consistent ruleIndex) | rule_id |
| result.level, otherwise rule.defaultConfiguration.level | severity |
| first physical location's artifact URI | canonical repository-relative file_path |
| startLine, startColumn | line_number, column_number |
| endLine, endColumn | numeric metadata |
| Fixed safe description | message |
| Model identity algorithm | finding_id |

SARIF levels error, warning and note map to HIGH, MEDIUM and LOW respectively. Missing, none or unmapped levels are UNKNOWN. The level is scanner-reported severity, not a CVSS score or risk decision. SARIF may collapse distinct upstream severities; this adapter does not invent CRITICAL from an error level.

## Outcome rules

| Situation | Outcome |
| --- | --- |
| Successful strict scan with valid findings | SUCCESS with findings |
| Successful strict scan with valid empty results | SUCCESS with no findings |
| Invalid or incomplete report with recoverable findings | PARTIAL with diagnostic |
| Unreadable, invalid or unsupported report without recoverable findings | FAILED with diagnostic |
| Nonzero process exit with readable findings | PARTIAL / EXECUTION_FAILED |
| Nonzero process exit without findings | FAILED |

The calling code must use strict mode without the findings-based exit option and pass the actual exit code. Even an apparently empty report from a failed process cannot return SUCCESS. Check the scan scope and rules separately; an empty report is evidence only about the scan performed, not proof of a vulnerability-free repository.

## Safety and supported scope

Only Semgrep SARIF 2.1.0 is supported. Relative paths are URI-decoded once and validated by the common model. Absolute paths, traversal, unsupported URI bases and invalid locations are rejected. The adapter never follows SARIF URLs or reads the referenced source files. It recognises the pinned exporter's source-root marker; run from the intended scan root. Raw messages, snippets, fixes, fingerprints and arbitrary metadata are excluded. Identifiers and paths are still upstream data and require appropriate handling; the adapter cannot guarantee that a malicious rule ID or filename contains no sensitive information.

The report is bounded at 32 MiB. Duplicate JSON keys, malformed JSON and nonstandard numeric constants are rejected. Valid findings survive a malformed neighbouring result with a non-success outcome. Repeated findings are retained for the later combined-integration task; identity is derived by the v1 model. Only the first physical location is captured for each finding. Unsupported SARIF extensions are outside this initial Semgrep-specific adapter.

## Reproduce

From the repository root after installing the package and pinned scanner:

```bash
python -m pytest -q tests/test_semgrep.py
python scripts/check_semgrep_adapter.py \
  --semgrep .scanner-tools/semgrep-venv/bin/semgrep \
  --output reports/scanners/semgrep-adapter.json
```

Python example for an existing strict scan's output:

```python
from opensecgate.adapters.semgrep import read_semgrep_sarif

outcome = read_semgrep_sarif("report.sarif", exit_code=0)  # actual recorded process exit
print(outcome.to_dict())
```

The synthetic fixture pair in `tests/fixtures/semgrep` was generated on 23 December 2026 using Semgrep 1.189.0 with the local WARNING rule and positive/clean Python examples in the smoke script. Snippet and fingerprint fields were removed before committing the fixtures; the test suite explicitly injects synthetic sensitive-text markers to test exclusion. No real repository code, live credentials or commercial-only fingerprints were used.

Local verification: Python 3.12.16, pinned pytest 9.2.0 and Ruff 0.17.6; 129 tests passed (56 adapter cases and 73 existing cases). Fresh pinned Semgrep positive and clean scans and missing-report handling passed. [CI run #27](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032664) passed all 129 tests and Ruff on Python 3.11.18 and 3.15.3. [Scanner run #11](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032641) passed the adapter smoke check; its release comparison flagged newer scanner versions. The 1.190.0 upgrade was checked locally and returned identical normalised smoke outcomes to 1.189.0. The original 1.189.0 fixtures remain available for regression testing. See [scanner update review](SCANNERS.md#scanner-update-review--23-december-2026).

## References

- [Semgrep rule syntax](https://docs.semgrep.dev/writing-rules/rule-syntax)
- [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [Common finding contract](FINDING_SCHEMA.md)
- [Scanner readiness and pinning](SCANNERS.md)
