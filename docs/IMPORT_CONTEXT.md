# Stage 3.03 — Imports in source files

OpenSecGate checks whether the supplied source files contain a static import associated with an OSV dependency finding. Each result keeps the finding ID, a reason and any matching or incomplete file labels.

| Source evidence | Result |
| --- | --- |
| A matching static import appears in a parsed file | IMPORTED |
| All supplied files parsed and no static import matched | NO_STATIC_IMPORT |
| There is no source group, the Python import mapping is unavailable, or parsing is incomplete without a match | UNKNOWN |

Python uses `ast.parse` to read absolute imports, including aliases and imports from a module. Supply the import name from trusted distribution metadata or project configuration. For example, the synthetic distribution `example-client` exposes `example_client`. Dotted names can identify a particular namespace member. Relative imports are ignored.

JavaScript uses Node's `vm.SourceTextModule` to parse ECMAScript module requests, including multiline imports and re-exports. The classifier sends file contents through standard input and never links or evaluates the module. It matches npm package names, including scoped packages and subpaths. Node built-ins, package-internal references and relative paths do not match npm findings.

Call `classify_imports` with a source group per ecosystem and OSV source path. Provide repository-relative display labels and corresponding local paths from the same revision. The function reads only those paths, accepts regular files up to 1 MiB, and records unreadable or unsupported files as incomplete. It supports Python `.py` and JavaScript `.mjs` and ESM `.js`. Node must support the experimental VM module parser flag. A failed or unavailable parser leaves that source incomplete. CommonJS, TypeScript and dynamic imports are outside this static check. An import is package-level evidence. Deployment reachability and the exact version loaded at runtime require additional evidence.

```python
from opensecgate.import_context import classify_imports

results = classify_imports(
    combined_report.findings,
    source_groups={
        ("PyPI", "api/requirements.txt"): {"api/app.py": "api/app.py"},
        ("npm", "web/package-lock.json"): {"web/app.mjs": "web/app.mjs"},
    },
    pypi_modules={"example-client": ("example_client",)},
)
for result in results:
    print(result.to_dict())
```

## Verification

```bash
python -m pip install -e '.[dev]'
python -m ruff check .
python -m pytest -q tests/test_import_context.py
python -m pytest -q
```

On 23 December 2026, all 480 tests passed locally on Python 3.12.16 and Node 24.24.0. The ten new cases cover multiline ECMAScript imports, re-exports, Python aliases, relative imports, dynamic imports, comments, incomplete files, missing mappings and an unavailable Node executable. The JavaScript fixture throws if it is evaluated. Its imports were found by parsing alone.

[Classifier](../src/opensecgate/import_context.py) · [Tests](../tests/test_import_context.py) · [Python AST](https://docs.python.org/3.11/library/ast.html) · [Node module parser](https://nodejs.org/api/vm.html#class-vmsourcetextmodule)
