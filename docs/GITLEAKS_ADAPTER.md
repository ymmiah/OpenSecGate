# Stage 2.4 — Gitleaks JSON adapter

**Implementation date:** 23 December 2026. **Scanner:** Gitleaks 8.30.1. **Scope:** saved, fully redacted directory-scan JSON. Git-history scanning is not supported by this adapter.

## Method and code

The adapter in `src/opensecgate/adapters/gitleaks.py` exposes `read_gitleaks_json(report_path, exit_code=..., repository_root=...)`. It reads at most 32 MiB, rejects invalid JSON, duplicated keys and non-standard numbers, validates records independently and returns the existing v1 Finding and ScanOutcome models.

| Gitleaks field | OpenSecGate field | Reason |
| --- | --- | --- |
| RuleID | rule_id | Preserve a validated rule identifier |
| File | file_path | Repository-relative POSIX path; reject unsafe paths |
| StartLine, StartColumn | line_number, column_number | Preserve source location when valid |
| EndLine, EndColumn | metadata.end_line, metadata.end_column | Safe location details |
| Secret, Match | Not retained | Reject supplied values unless exactly REDACTED |
| Commit, Fingerprint, Author, Email, Message, Entropy, Description, Tags | Not retained | No sensitive content or raw scanner metadata |
| No native severity in supported report | UNKNOWN | Do not invent a severity |

Category is secret, scanner is gitleaks and the message is fixed to "Potential secret detected." Identity uses the existing v1 SHA-256 contract; colliding safe identities receive deterministic occurrence indices based on end coordinates and multiplicity. IDs may change when multiplicity changes. No secret or fingerprint contributes to identity. Invalid source paths or coordinates preserve safe rule evidence and yield PARTIAL; no scanner-referenced source files are opened. Nonempty Commit is rejected as outside directory scope.

## Reproduce the experiment

Use the pinned Linux x86-64 release from [Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1). The downloaded archive matched SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`.

```bash
python -m pip install -e '.[dev]'
python -m ruff check src tests scripts
python -m pytest -q
bash scripts/install-scanners.sh
python scripts/check_gitleaks_adapter.py --gitleaks .scanner-tools/bin/gitleaks --output reports/scanners/gitleaks-adapter.json
```

The smoke script writes a temporary rule with ID `opensecgate-synthetic-marker` and literal regex `OPENSECGATE_SYNTHETIC_MARKER`. It creates a temporary directory containing a harmless text marker and invokes the scanner from that directory. It writes reports outside the scan directory.

```bash
gitleaks dir . --config /path/to/rule.toml --redact=100 --exit-code=23 --report-format=json --report-path /path/to/report.json
```

The positive scan returns exit 23 and one normalised finding at example.txt, line 1, column 8. Both raw Match and Secret are REDACTED. The clean scan returns exit 0 and an empty array. Invalid TOML produces exit 1 and a failed outcome. The archived [local evidence](evidence/stage-2-4-gitleaks.json) contains only normalised synthetic results and process status.

## Outcome handling

- 0 and an empty, valid array: SUCCESS, zero findings.
- 23 and a valid nonempty array: SUCCESS, findings detected.
- Unexpected process exit, inconsistent report or invalid records: PARTIAL if safe findings survive, otherwise FAILED.
- Missing or unreadable report: FAILED.
- An empty report alone does not establish that the scanner examined the intended directory.

**Observed upstream limitation:** With the custom rule, a scan of a nonexistent directory emitted a warning containing `lstat missing-directory: no such file or directory`, scanned zero bytes, returned exit 0 and wrote `[]`. The initial negative smoke check failed. The revised failure test uses a malformed TOML configuration, which genuinely returns exit 1. The smoke record preserves the missing-directory observation separately. The later scanner runner must verify directory existence and scan scope before invocation, use a new report path, and handle scanner warnings. The current report-only parser cannot independently verify execution scope.

## Verification and remaining scope

70 new test cases cover positive and clean reports, redaction, paths, invalid JSON, process exits, duplicate identities, safe metadata and partial failures. Local Python 3.12.16: 274 tests passed; Ruff passed. [CI #32](https://github.com/ymmiah/OpenSecGate/actions/runs/51234027026) passed 274 tests and Ruff on both pinned Python versions; [scanner readiness #16](https://github.com/ymmiah/OpenSecGate/actions/runs/51234026993) passed all scanner checks, adapter smoke checks, upstream release comparison and evidence upload.

The report may include user-controlled rule IDs and filenames. Valid syntax does not prove they contain no sensitive material. No real credentials should be used in tests or published reports. This stage does not validate whether a detected secret is live, scan Git history, make a gate decision or implement the final CLI.
