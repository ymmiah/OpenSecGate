# Stage 3.06 — GitHub Actions workflow privilege

OpenSecGate pairs normalised zizmor findings with the exact workflow file from the same revision. It records three pieces of static evidence alongside the original finding ID.

| Signal | What is recorded |
| --- | --- |
| Write permissions | Whether the workflow or any job declares `write-all` or a `write` permission. An omitted declaration remains unknown when a job inherits outside the supplied file. |
| Risky triggers | Which of `pull_request_target`, `workflow_run` and `issue_comment` appear in the workflow's event declarations. A recognised event signals a review point. |
| Unpinned actions | Whether a GitHub action or reusable workflow uses a ref other than a full 40-character commit SHA, or a Docker action lacks a SHA-256 digest. Local references require no remote ref. |

A positive declaration survives when another declaration is unknown. The overall status is partial when a signal lacks enough evidence. Static declarations show the requested workflow configuration. Effective token permissions also depend on repository settings, invocation and job execution context. The classifier inspects local declarations, so nested workflows, local composite actions and the origin of a SHA require separate verification.

## Use with the combined scanner report

```python
from opensecgate.workflow_context import classify_workflow_privilege

contexts = classify_workflow_privilege(
    combined_report.findings,
    workflow_files={".github/workflows/ci.yml": "evidence/ci.yml"},
)
for finding_context in contexts:
    print(finding_context.to_dict())
```

Only explicitly mapped, direct workflow files are paired to findings. The parser uses the pinned PyYAML 6.0.5 base loader to preserve literal keys such as GitHub's `on` and restrict objects to simple data. It rejects duplicate keys, explicit YAML tags and anchors or aliases. It bounds input to 256 KiB and never fetches an action or executes a workflow. Missing, unreadable and unsupported inputs retain their evidence status.

## Verification

The saved zizmor fixture has two findings from a synthetic source that declares `write-all` and uses a version tag. Both findings retain their IDs and the associated workflow context. The project CI workflow from the merged Stage 3.05 revision uses explicit read permissions and full commit pins. The [saved comparison](evidence/stage-3-06-workflow.json) contains both results. Additional tests exercise the supported event forms, job overrides, Docker digests, absent permissions, duplicate keys and rejected YAML tags.

```bash
python -m pip install -e '.[dev]'
python -m pip check
python -m ruff check .
python -m pytest -q tests/test_workflow_context.py
python -m pytest -q
```

All 528 local tests passed on Python 3.12.16, including 18 new cases. Ruff formatted the edited files and passed. The scanner fixture replay returned 13 findings and the clean replay passed.

[Classifier](../src/opensecgate/workflow_context.py) · [Tests](../tests/test_workflow_context.py) · [GitHub workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) · [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use) · [zizmor audits](https://docs.zizmor.sh/audits/)
