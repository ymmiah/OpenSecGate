# Stage 2.6 — Combined scanner evidence

OpenSecGate reads four reports from the same project revision and returns one ordered list of normalised findings. Each scan entry records the scanner version, process exit code, outcome, diagnostic and the positions of that scan’s findings in the list.

## How to read the result

| Scope and findings | Status | Clean |
| --- | --- | --- |
| All four reports succeeded and there are zero findings | SUCCESS | Yes |
| All four reports succeeded and there are findings | SUCCESS | No |
| Some evidence survived a missing, failed or incomplete scan | PARTIAL | No |
| No usable report survived | FAILED | No |
| Reports disagree on details attached to the same finding ID | PARTIAL | No |

Identical findings share a list entry and keep their source references. Both versions of a disputed finding are retained. Separate occurrence indexes preserve separate detections. Reusing one physical report file for two scanners is rejected because two different scanners can produce the same empty JSON array.

## Observed result

| Tool | Version | Exit code | Findings |
| --- | --- | ---: | ---: |
| Semgrep | 1.190.0 | 0 | 1 |
| OSV-Scanner | 2.8.1 | 1 | 9 |
| Gitleaks | 8.30.1 | 23 | 1 |
| zizmor | 1.33.1 | 14 | 2 |

A fresh run on 23 December 2026 returned **13 findings**, `SUCCESS` and `is_clean=false`. The saved positive fixtures produced the same findings. The Semgrep fixture was captured with version 1.189.0, and its recorded version stays with that report. Four clean fixtures returned `SUCCESS` and `is_clean=true`. With one clean report omitted, the result was `PARTIAL` and `is_clean=false`.

The live run used synthetic source and workflow files, a deliberately redacted test marker and advisory lookups on two manifests. The workflow and listed packages were never executed. The OSV feed may change the live count. The smoke test checks known advisory aliases for both packages.

## Reproduce and inspect

```bash
python -m pip install -e '.[dev]'
python -m pytest -q tests/test_integration.py
python scripts/check_combined_scanners.py
bash scripts/install-scanners.sh
python scripts/check_combined_scanners.py --live
```

The fixture replay works without the scanner tools. Use a supported Linux host for the fresh run. Record the actual version and exit code alongside every report and supply the original scan root for absolute paths. See [the integration code](../src/opensecgate/integration.py), [the saved sample](evidence/stage-2-6-combined.json), [merged PR #9](https://github.com/ymmiah/OpenSecGate/pull/9), [post-merge Python CI](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048848) and [post-merge scanner readiness](https://github.com/ymmiah/OpenSecGate/actions/runs/51240048843).
