# Stage 3.07 — Known, unknown and inapplicable context

The context builder prepares observations for one normalised finding. Each observation carries a state, a reason and a value where one is available. The finding ID ties the context to the original scanner evidence.

| State | Meaning | Example |
| --- | --- | --- |
| KNOWN | The check applies and has a usable value. | A supplied workflow parsed successfully and declares no write permissions. Its value is `false`. |
| UNKNOWN | The check applies and the evidence cannot determine a value. | A workflow has no local permissions declaration and its repository settings were unavailable. Its value is `null`. |
| NOT_APPLICABLE | The check does not apply to this finding category. | Workflow permissions for a dependency finding carry `null` and the reason `CATEGORY_NOT_APPLICABLE`. |

## How the six signals are represented

- **Dependencies** can have a role, scope, static import observation and exploitation evidence. A source import result of `false` means no static match in the checked files.
- **Secrets** can have a location, including a reviewed fixture. This classification describes where the finding appeared.
- **Workflows** can have separate observations for write permissions, risky triggers and unpinned references. A known empty list of triggers means the supplied workflow contained none of the selected risky triggers.
- **Code findings** carry inapplicable states for these six checks.

A known EPSS score of zero is retained. EPSS availability describes whether at least one CVE has a usable score, and each CVE retains its own score and percentile states. One scored CVE does not fill the evidence gap for another CVE. KEV membership follows the Stage 3.04 finding-level aggregation and preserves uncertainty where appropriate.

## Use and verification

```python
from opensecgate.context import build_finding_context

context = build_finding_context(
    finding,
    dependency_role=role_evidence,
    dependency_scope=scope_evidence,
    source_import=import_evidence,
    exploitation=exploitation_evidence,
)
print(context.to_dict())
```

Supply only the applicable observations for that finding. The builder rejects evidence carrying a different finding ID and rejects inconsistent combinations such as UNKNOWN with a value of false. Stage 3.08 will join the six signal providers over the combined scan report.

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_context.py
python -m pytest -q
```

On 23 December 2026, all 539 tests passed locally, including 11 new cases. The tests cover category applicability, reason preservation, evidence identity, known false values, zero scores, empty triggers and partially available CVE evidence.

[Context builder](../src/opensecgate/context.py) · [Tests](../tests/test_context.py) · [Implementation record](IMPLEMENTATION_RECORD.md)
