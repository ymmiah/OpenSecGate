# Stage 2.5 — zizmor JSON-v1 adapter

**Implementation date:** 23 December 2026. **Scanner:** zizmor 1.33.1. **Scope:** offline local YAML input, explicit JSON v1, strict collection, default severity exit codes.

## Method and implementation

`src/opensecgate/adapters/zizmor.py` exposes `read_zizmor_json(report_path, exit_code=..., repository_root=...)`. It validates a bounded 32 MiB JSON array, rejects duplicate JSON keys and non-standard numbers, parses records independently and produces the existing Finding and ScanOutcome models.

| Upstream field | Normalised field or treatment |
| --- | --- |
| ident | rule_id; restricted identifier syntax |
| determinations.severity | Informational → INFO; Low → LOW; Medium → MEDIUM; High → HIGH; invalid → UNKNOWN and PARTIAL |
| locations[].symbolic.kind = Primary | Each primary location yields one occurrence; Hidden or contextual locations do not create findings |
| symbolic.key.Local.verbatim_path | Validated repository-relative local YAML path; absolute paths require the original lexical scan root |
| concrete.location.start_point.row and column | Add one to each zero-based coordinate |
| concrete.location.end_point | Add one; preserve range in safe metadata |
| ignored | Must be false in the supported report; ignored or malformed records mark evidence incomplete |
| desc, annotation, feature, comments, route, fixes, URLs, confidence and persona | Not copied to v1 output; the common schema has no dedicated confidence field |

Category is workflow, scanner is zizmor, and the message uses fixed text. Duplicate v1 identities are preserved using stable ordinal indices ordered by severity and end coordinates. Adding/removing duplicate occurrences may change their ordinal identities. Invalid primary location or missing primary evidence retains a safe rule finding but marks the report PARTIAL. Remote source keys are unsupported. The adapter never opens files referenced by the report.

## Reproduction

The [pinned release](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) archive matched SHA-256 `3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43`. [Official usage documentation](https://docs.zizmor.sh/usage/) describes JSON-v1 row indexing, strict collection and exit codes.

```bash
python -m pip install -e '.[dev]'
python -m ruff check src tests scripts
python -m pytest -q
bash scripts/install-scanners.sh
python scripts/check_zizmor_adapter.py --zizmor .scanner-tools/bin/zizmor --output reports/scanners/zizmor-adapter.json
```

The actual scanner command runs from a temporary repository containing synthetic files, never executed as workflows:

```bash
zizmor --offline --strict-collection --no-config --format=json-v1 .github/workflows/positive.yml
```

Positive input contains an unpinned checkout action and write-all permissions. The pinned scanner yielded two findings: artipacked (Medium) and unpinned-uses (High). The latter has a hidden and a primary location; only the primary produces a finding at line 8, column 15, with end line 8, column 34. Clean input uses an echo step and empty permissions. The actual raw report was reduced to field-only fixtures; the archived [normalised synthetic evidence](evidence/stage-2-5-zizmor.json) excludes raw workflow text.

## Exit codes and scope

| Case | Outcome |
| --- | --- |
| 0 and valid empty report | SUCCESS, no findings |
| 11–14 and corresponding highest severity in valid nonempty report | SUCCESS, findings |
| 1 (audit error), 2 (usage error), 3 (no inputs), other codes | FAILED without safe findings; PARTIAL with retained findings |
| Mismatch between severity, report and exit code | FAILED or PARTIAL |
| Invalid, unreadable or incomplete evidence | FAILED or PARTIAL |

Do not use --no-exit-codes for this adapter. Scope validation remains the caller's responsibility. The parser cannot independently determine whether all intended files were collected.

## Observed errors and limitations

During implementation, Ruff TRY004 flagged ValueError for an invalid location-kind type; changed to TypeError. Ruff and 355 tests passed afterwards (81 new). The actual missing file returned exit 1, with "fatal: no audit was performed" and "invalid input". Malformed YAML returned exit 1 with "did not find expected ',' or ']'" under strict collection. Auditing the mixed directory without strict collection returned exit 14, two records and a parse warning; strict collection returned exit 1 instead. This experiment demonstrates why the execution runner must use strict collection and validate inputs.

Local Python 3.12.16 verification and pinned scanner smoke passed. [CI #35](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360194) passed 355 tests and Ruff on Python 3.11.18 and 3.15.3; [scanner readiness #19](https://github.com/ymmiah/OpenSecGate/actions/runs/51235360116) passed all four adapter smoke checks, upstream release comparison and evidence upload. Offline audit does not cover online-only rules. No policy decision, context enrichment or final execution wrapper is introduced. A syntactically valid rule ID or filename may still contain sensitive data, so test evidence uses only synthetic inputs.
