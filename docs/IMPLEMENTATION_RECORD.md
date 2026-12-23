# OpenSecGate — implementation and troubleshooting record

**Updated 23 December 2026.** This record follows the work from the initial environment to Stage 2.4. It complements the dated [logbook](LOGBOOK.md), [checklist](DEPLOYMENT_CHECKLIST.md), Git history and stage specifications. The commit diff is the exact source-code record. Commands below are reproducible examples unless marked as an observed command. Do not publish live credentials, private scan output or unredacted logs.

## Implementation trace

| Stage and date | Code, method and decision | Evidence |
| --- | --- | --- |
| 1.1 (19 Nov–10 Dec) | Python package in pyproject.toml and src/opensecgate; scripts/ci.sh and .github/workflows/ci.yml install the pinned development environment, run dependency checks, Ruff and pytest and upload evidence. Python 3.11.18 is the research baseline; 3.15.3 is compatibility coverage. Dependabot groups weekly updates. | [PR #1](https://github.com/ymmiah/OpenSecGate/pull/1), [CI](https://github.com/ymmiah/OpenSecGate/actions/runs/48516456340), [logbook](LOGBOOK.md) |
| 1.2 (10 Dec) | src/opensecgate/models.py defines finding validation, safe metadata, canonical v1 identities and explicit SUCCESS/PARTIAL/FAILED scan outcomes. Test model serialisation, invalid input and identity stability. | [Schema](FINDING_SCHEMA.md), [PR #2](https://github.com/ymmiah/OpenSecGate/pull/2), [CI #15](https://github.com/ymmiah/OpenSecGate/actions/runs/48534490829): 73 tests per Python |
| 2.1 (10 Dec) | config/scanner-versions.json, scripts/install-scanners.sh, scripts/check-scanners.sh, scripts/scanner_tools.py and scanner-check.yml install exact releases, compare checksums and test actual positive and negative scanner execution. | [PR #3](https://github.com/ymmiah/OpenSecGate/pull/3), [scanner #6](https://github.com/ymmiah/OpenSecGate/actions/runs/48537570829), [scanner specification](SCANNERS.md) |
| 2.2 (23 Dec) | src/opensecgate/adapters/semgrep.py maps SARIF 2.1.0 rule ID, severity and source location to v1 findings; strips raw explanation and snippets. Tests and fresh synthetic positive/empty reports. Review newer Semgrep 1.190.0 and OSV 2.8.1 releases and verify checksums/compatibility. | [PR #5](https://github.com/ymmiah/OpenSecGate/pull/5), [CI #28](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915426) 129 per Python, [scanner #12](https://github.com/ymmiah/OpenSecGate/actions/runs/51230915534), [specification](SEMGREP_ADAPTER.md), [local evidence](evidence/stage-2-2-semgrep.json) |
| 2.3 (23 Dec) | src/opensecgate/adapters/osv.py reads source JSON, group aliases and package identity; uses upstream group severity, maps absent scores to UNKNOWN, handles exit 1 as findings. Scan synthetic npm/PyPI lockfiles with --no-resolve --all-vulns; no vulnerable dependencies installed or executed. Fourteen advisory records became nine findings. | [PR #6](https://github.com/ymmiah/OpenSecGate/pull/6) merged, [CI #30](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326560) 204 per Python, [scanner #14](https://github.com/ymmiah/OpenSecGate/actions/runs/51232326275), [specification](OSV_ADAPTER.md), [local evidence](evidence/stage-2-3-osv.json) |
| 2.4 (23 Dec) | src/opensecgate/adapters/gitleaks.py normalises redacted directory JSON, validates locations and redaction, preserves safe occurrence identity and explicitly handles invalid outputs. tests/test_gitleaks.py adds 70 cases; scripts/check_gitleaks_adapter.py runs actual redacted synthetic scans. | [Specification](GITLEAKS_ADAPTER.md), [local evidence](evidence/stage-2-4-gitleaks.json), 274 local tests passed, [CI #32](https://github.com/ymmiah/OpenSecGate/actions/runs/51234027026) 274 per Python, [scanner readiness #16](https://github.com/ymmiah/OpenSecGate/actions/runs/51234026993) passed; [PR #7](https://github.com/ymmiah/OpenSecGate/pull/7) merged |

| 2.5 (23 Dec) | src/opensecgate/adapters/zizmor.py reads strict offline JSON v1, maps severity and local primary locations, converts zero-based coordinates, validates exit consistency and strips raw workflow text. tests/test_zizmor.py adds 81 cases; scripts/check_zizmor_adapter.py verifies actual inputs. | [Specification](ZIZMOR_ADAPTER.md), [local evidence](evidence/stage-2-5-zizmor.json), 355 local tests passed; [CI #35](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360194) 355 per Python; [scanner readiness #19](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360116) passed; [PR #8](https://github.com/ymmiah/OpenSecGate/pull/8) open |

## Errors, investigation and resolution

| Stage | Actual observation | Diagnosis and corrective action | Verification / remaining risk |
| --- | --- | --- | --- |
| 1.2 | Ruff UP035 in CI #14 | Import Mapping from collections.abc; do not bypass lint. | [Failed run](https://github.com/ymmiah/OpenSecGate/actions/runs/48534353577), [fix](https://github.com/ymmiah/OpenSecGate/commit/ef1fabe4dfbe9d94daf8d0293fbbd64ef93099b4), CI #15 success. |
| 2.1 | Initial zizmor fixture returned no finding | Replace fixture with an unpinned action in a temporary workflow; never execute that workflow. | Scanner #3 positive test passed. |
| 2.1 | OSV exit 127 and Gitleaks exit 126 in CLI negative checks | Different scanner error conventions; check nonzero exit and usage diagnostic rather than a shared code. | [Scanner #3](https://github.com/ymmiah/OpenSecGate/actions/runs/48537036119), checks passed in #4. |
| 2.1 | Unauthenticated release API rate limit | Use read-only GitHub token for release check only, not scanner execution. | [Scanner #4](https://github.com/ymmiah/OpenSecGate/actions/runs/48537228373), scanner #6 success. |
| 2.2 | Observed command PYTHONPATH=src python -m pytest -q: 72 passed, 1 failed; PackageNotFoundError: No package metadata was found for opensecgate | Source import alone does not install distribution metadata. Run python -m pip install -e '.[dev]' before tests. | Subsequent local suite passed. |
| 2.2 | Ruff TRY004 | Invalid type should raise TypeError rather than ValueError; handle it explicitly. | Ruff passed. |
| 2.2 | Actual SARIF tool name Semgrep OSS and rule-default severity | Correct parser assumptions based on real exporter output. | Real fixture and smoke check passed. |
| 2.2 | [Scanner #11](https://github.com/ymmiah/OpenSecGate/actions/runs/51230032641) failed upstream comparison; Semgrep 1.190.0 versus 1.189.0, OSV 2.8.1 versus 2.7.1 | Review official releases, verify OSV binary digest and Semgrep wheel hash, retest before pin update; keep comparison active. | CI #28 and scanner #12 passed; Semgrep normalised outputs matched across versions. |
| 2.3 | Actual OSV absolute source.path and resolution-dependent records | Use lexical repository-root mapping and --no-resolve to keep synthetic lockfile evidence reproducible. Group overlapping advisory identifiers without duplicate findings. | 75 new tests, nine grouped findings, clean idna snapshot and missing-lockfile exit 127 verified. |
| 2.4 | Ruff C408 Unnecessary dict() call; TRY004 Prefer TypeError exception for invalid type | Replace dict() call with literal; use TypeError for invalid array root/record type. | Ruff and 274 tests passed. |
| 2.4 | RuntimeError: Invalid scan path incorrectly treated as clean or findings | Gitleaks with custom rule warned lstat missing-directory: no such file or directory, returned 0 and wrote []; the original negative smoke assumption was wrong. Record observation, test invalid TOML separately. | Invalid TOML exit 1, FAILED/REPORT_UNREADABLE; actual positive and clean smoke passed. Input directory existence, scope and warning checks are required in the future execution runner. |

| 2.5 | Ruff TRY004 Prefer TypeError exception for invalid type | Changed invalid location-kind exception to TypeError. | Ruff and 355 tests passed. |
| 2.5 | Actual malformed YAML: did not find expected comma or closing bracket; non-strict collection warned, returned exit 14 and two records | Strict collection prevents a partially collected input set being treated as fully analysed. Use --strict-collection, verify local input scope before execution. | Strict mixed scan exit 1, FAILED; missing input exit 1; positive exit 14 and clean exit 0. |

The earlier logbook and linked CI runs are the source of historical details. Historical raw terminal output is not reconstructed where it was not retained. GitHub artefacts may expire; local sanitised snapshots above are versioned separately. This is an evidence record of development, not a claim that all historical raw logs are available.

## Reproduce and review

```bash
python -m pip install -e '.[dev]'
python -m ruff check src tests scripts
python -m pytest -q
bash scripts/install-scanners.sh
bash scripts/check-scanners.sh
```

See each adapter specification and the scanner workflow for exact smoke invocation, arguments, pins and fixture construction. Local development on 23 December used Python 3.12.16 and Ruff 0.17.6, with the CI matrix providing Python 3.11.18 and 3.15.3 verification. Local commands, report inputs and normalised outputs are distinct from remote CI evidence.

## Required entry for each future change

Record the date and task ID, objective, exact files/functions and commit diff, method and rationale, versions and inputs, actual reproduction commands, expected and observed results, complete safe error text, cause investigation, corrective diff, regression coverage, CI links and outcomes, remaining limitations, and next task. Link the entry from the checklist and Notion. If there were no unexpected errors, state that explicitly. Separate deliberate negative tests from unexpected failures and merged work from proposed changes. Redact confidential material before saving.
