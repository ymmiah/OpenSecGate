# Stage 3.08 — Combined context enrichment

The enrichment entry point takes the combined scanner report and explicitly paired local context inputs. It returns the same scan outcome and one context record per finding, in the same order. Finding position is preserved even when two observations share a finding ID because their details conflict.

```python
from datetime import date
from opensecgate.enrichment import ContextInputs, enrich_report

inputs = ContextInputs(
    as_of=date(2026, 12, 23),
    npm_lockfiles={"package-lock.json": "evidence/package-lock.json"},
    workflow_files={".github/workflows/ci.yml": "evidence/ci.yml"},
)
result = enrich_report(combined_report, inputs=inputs)
print(result.to_dict())
```

The input object also accepts paired pip reports, matching source files, Python import names, KEV and EPSS snapshots and reviewed secret-location rules. Use the same project revision and scan scope for paired files. The original scan outcome and per-source diagnostics remain visible. Missing context on a finding does not turn a partial scan into a clean one. KEV and EPSS retain independent snapshot records.

## Saved replay

Both scenarios start with 13 findings from the saved reports for Semgrep, OSV-Scanner, Gitleaks and zizmor. The replay uses synthetic resolver and advisory evidence, so the example's score and membership values are test inputs. No package or workflow is installed or run.

| Signal | Supplied evidence | Malformed EPSS and missing workflow source |
| --- | --- | --- |
| Dependency relationship | Direct | Direct |
| Dependency scope | Production | Production |
| Static import | Found | Found |
| Exploitation evidence | Synthetic KEV membership is false and EPSS score is zero | KEV membership remains false and EPSS is unknown |
| Secret location | Reviewed fixture | Reviewed fixture |
| Workflow privilege | Write permission and unpinned reference observed | Unknown |

The [saved comparison](evidence/stage-3-08-enrichment.json) shows representative contexts. Re-run the full replay to regenerate the complete JSON under `reports/context/`.

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_enrichment.py
python scripts/check_context_enrichment.py
```

Five new end-to-end cases verify all six signals, malformed or missing inputs, partial scan outcomes, clean scans and repeated finding identities. All 544 tests passed locally on 23 December 2026. Ruff formatted the three new Python files. The shared CI script now saves the full replay alongside the unit test evidence.

[Entry point](../src/opensecgate/enrichment.py) · [Replay script](../scripts/check_context_enrichment.py) · [Tests](../tests/test_enrichment.py)
