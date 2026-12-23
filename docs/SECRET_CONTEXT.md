# Stage 3.05 — Secret locations

OpenSecGate adds path context to a redacted Gitleaks finding. The result contains the existing finding ID, a location label and a reason. It uses the normalised path already available in the finding. Path evidence alone cannot establish whether a credential is active or whether the file ships with a particular release.

| Reported path | Example rules | Location |
| --- | --- | --- |
| `src/service.py` | `src` is an application root | APPLICATION |
| `tests/fixtures/synthetic.txt` | This exact file was reviewed and listed | FIXTURE |
| `tests/fixtures/other.txt` | No rule matches this file | UNKNOWN |
| `src/tests/fixtures/overlap.txt` | Both application and fixture rules match | APPLICATION |
| No path supplied | The scan has no usable file location | UNKNOWN |

## Use with scanner findings

```python
from opensecgate.secret_context import SecretLocationRules, classify_secret_locations

rules = SecretLocationRules(
    application_paths=("src", "app.py", ".github/workflows"),
    fixture_files=("tests/fixtures/synthetic.txt",),
)
context = classify_secret_locations(combined_report.findings, rules=rules)
for item in context:
    print(item.to_dict())
```

Application rules match an exact path or a path beneath that directory. Fixture rules match exact files. Both use case-sensitive, repository-relative paths. Encoded paths, globs and malformed paths in rules are rejected. With no supplied rules the location stays unknown. Use rules from the reviewed base revision when assessing a pull request. A fixture label is location evidence and carries no automatic exemption.

The classifier performs no filesystem operations. It keeps the original finding ID and returns only the location and reason alongside it. Scan completeness remains part of the existing scanner outcome.

## Verification

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_secret_context.py
python -m pytest -q
```

The 21 new cases check literal path handling, application precedence, unknown paths, rule validation and the previous stage's fully redacted Gitleaks fixture. Ruff formatted the new test file before verification. All 510 tests passed locally.

[Classifier](../src/opensecgate/secret_context.py) · [Tests and worked cases](../tests/test_secret_context.py) · [Gitleaks fixture provenance](GITLEAKS_ADAPTER.md)
