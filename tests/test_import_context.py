import shutil

import pytest

from opensecgate.import_context import ImportStatus, classify_imports
from opensecgate.models import Category, Finding, Scanner, Severity


def finding(ecosystem, name, path):
    return Finding(
        scanner=Scanner.OSV,
        category=Category.DEPENDENCY,
        rule_id="TEST",
        severity=Severity.MEDIUM,
        message="Synthetic evidence.",
        file_path=path,
        package_ecosystem=ecosystem,
        package_name=name,
        package_version="1.0.0",
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import example_client.api as client", ImportStatus.IMPORTED),
        ("from example_client import api", ImportStatus.IMPORTED),
        ("from example import client", ImportStatus.NO_STATIC_IMPORT),
        ("from .example_client import internal", ImportStatus.NO_STATIC_IMPORT),
        ("# import example_client\ns = 'import example_client'", ImportStatus.NO_STATIC_IMPORT),
        ("importlib.import_module('example_client')", ImportStatus.NO_STATIC_IMPORT),
        ("from example_client import", ImportStatus.UNKNOWN),
    ],
)
def test_python_ast(tmp_path, source, expected):
    path = tmp_path / "app.py"
    path.write_text(source)
    dependency = finding("PyPI", "Example.Client", "api/requirements.txt")
    (result,) = classify_imports(
        [dependency],
        source_groups={("PyPI", dependency.file_path): {"api/app.py": path}},
        pypi_modules={"example-client": ("example_client",)},
    )
    assert result.finding_id == dependency.finding_id
    assert result.status == expected
    assert result.matched_files == (("api/app.py",) if expected == ImportStatus.IMPORTED else ())


def test_unknown_scope_or_mapping_and_partial_positive(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("from google.cloud import storage")
    scope = {
        ("PyPI", "api/requirements.txt"): {"api/app.py": path, "api/lost.py": tmp_path / "lost"}
    }
    results = classify_imports(
        [
            finding("PyPI", "google-cloud-storage", "api/requirements.txt"),
            finding("PyPI", "google-cloud-translate", "api/requirements.txt"),
            finding("PyPI", "example", "api/requirements.txt"),
            finding("PyPI", "example", "other/requirements.txt"),
        ],
        source_groups=scope,
        pypi_modules={
            "google-cloud-storage": ("google.cloud.storage",),
            "google-cloud-translate": ("google.cloud.translate",),
        },
    )
    assert [r.reason for r in results] == [
        "STATIC_IMPORT_FOUND",
        "INCOMPLETE_SOURCE_SCOPE",
        "NO_IMPORT_MAPPING",
        "NO_SOURCE_SCOPE",
    ]
    assert results[0].incomplete_files == ("api/lost.py",)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node required for ECMAScript parser test")
def test_npm_parser_handles_multiline_imports_and_never_evaluates_source(tmp_path):
    path = tmp_path / "app.mjs"
    path.write_text(
        "import { x }\nfrom '@example/lib/subpath';\n"
        "export { y } from 'second-package';\n"
        "import fs from 'fs';\n"
        "const text = \"import 'false-package'\";\n"
        "const later = () => import('other-package');\n"
        "throw Error('This code must never be evaluated');"
    )
    results = classify_imports(
        [
            finding("npm", n, "web/package-lock.json")
            for n in ("@example/lib", "second-package", "fs", "false-package", "other-package")
        ],
        source_groups={("npm", "web/package-lock.json"): {"web/app.mjs": path}},
    )
    assert [r.status for r in results] == [ImportStatus.IMPORTED] * 2 + [
        ImportStatus.NO_STATIC_IMPORT
    ] * 3


def test_unavailable_node_and_unsupported_source_are_unknown(tmp_path):
    path = tmp_path / "entry.mjs"
    path.write_text("import 'example';")
    results = classify_imports(
        [finding("npm", "example", "package-lock.json")],
        source_groups={("npm", "package-lock.json"): {"entry.mjs": path, "legacy.cjs": path}},
        node_executable=tmp_path / "missing-node",
    )
    assert results[0].status == ImportStatus.UNKNOWN
    assert results[0].incomplete_files == ("entry.mjs", "legacy.cjs")
