"""Focused regression tests for exact public database and project evidence."""
import hashlib
import json
import zipfile
from datetime import date

from opensecgate.advisory_evidence import read_advisory
from opensecgate.models import Category, Finding, Scanner, Severity
from opensecgate.osv_cache import stage_databases, unchanged_databases
from opensecgate.runner import _python_runtime_declarations

DAY = date(2026, 12, 29)


def fixture_archive(tmp_path, source_date="2026-12-29"):
    root = tmp_path / "cache"
    p = root / "osv-scalibr" / "PyPI" / "all.zip"
    p.parent.mkdir(parents=True)
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("CVE-2099-0001.json", json.dumps({
            "id": "CVE-2099-0001", "summary": "Synthetic credential issue",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "example"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [
                              {"introduced": "0"}, {"fixed": "2.0"}]}]}],
        }))
    data = p.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    (root / "manifest.json").write_text(json.dumps({"schema_version": 1, "databases": {
        "PyPI": {"sha256": sha, "bytes": len(data), "source_date": source_date}}}))
    return root, p, sha


def test_hash_verified_archive_copy_and_range(tmp_path):
    root, _, sha = fixture_archive(tmp_path)
    out = tmp_path / "stage"
    (record,) = stage_databases(root, out, ["PyPI"], DAY)
    assert record.status == "VERIFIED" and record.sha256 == sha
    f = Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY, rule_id="CVE-2099-0001",
                message="Synthetic", severity=Severity.HIGH, file_path="requirements.txt",
                package_ecosystem="PyPI", package_name="example", package_version="1.1")
    with zipfile.ZipFile(out / "osv-scalibr/PyPI/all.zip") as z:
        fact = read_advisory(z, sha, f)
    assert fact is not None and fact.fixed_boundary == "2.0"


def test_offline_cache_tampering_and_future(tmp_path):
    root, p, _ = fixture_archive(tmp_path)
    raw = p.read_bytes()
    p.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    (record,) = stage_databases(root, tmp_path / "stage", ["PyPI"], DAY)
    assert record.status == "DIGEST_MISMATCH"
    p.write_bytes(raw)
    (record,) = stage_databases(root, tmp_path / "future", ["PyPI"], date(2026, 12, 28))
    assert record.status == "FUTURE"


def test_stale_archive_is_not_fresh(tmp_path):
    root, _, _ = fixture_archive(tmp_path, "2026-12-01")
    (record,) = stage_databases(root, tmp_path / "stale", ["PyPI"], DAY)
    assert record.status == "STALE"


def test_project_direct_runtime_pin_not_guessed_from_flat_requirements(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="synthetic"\ndependencies=["Example>=1,<2"]\n'
    )
    pins = {"requirements.txt": {("PyPI", "example", "1.5"), ("PyPI", "other", "2.0")}}
    result = _python_runtime_declarations(tmp_path, [("pyproject.toml", "")], pins)
    assert result == {"requirements.txt": frozenset({("example", "1.5")})}


def test_wheel_module_mapping_is_version_bound_and_hash_checked(tmp_path):
    from opensecgate.wheel_evidence import verified_wheel_modules

    cache = tmp_path / "wheels"
    cache.mkdir()
    wheel = cache / "example-1.5-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("example_module/__init__.py", "# inert")
        z.writestr("example-1.5.dist-info/METADATA", "Name: example\nVersion: 1.5\n")
        z.writestr("example-1.5.dist-info/top_level.txt", "example_module\n")
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (cache / "manifest.json").write_text(json.dumps({"schema_version": 1, "wheels": [
        {"file": wheel.name, "sha256": sha}]}))
    mapping, records = verified_wheel_modules(cache, {("example", "1.5")})
    assert mapping == {"example": ("example_module",)} and records[0]["sha256"] == sha
    mapping, _ = verified_wheel_modules(cache, {("example", "1.5"), ("example", "2.0")})
    assert not mapping
    wheel.write_bytes(wheel.read_bytes() + b"tamper")
    mapping, records = verified_wheel_modules(cache, {("example", "1.5")})
    assert not mapping and not records


def test_advisory_unknown_fixed_boundary_is_not_fabricated(tmp_path):
    from dataclasses import replace

    root, archive, sha = fixture_archive(tmp_path)
    f = Finding(scanner=Scanner.OSV, category=Category.DEPENDENCY, rule_id="CVE-2099-0001",
                message="Synthetic", severity=Severity.HIGH, file_path="requirements.txt",
                package_ecosystem="PyPI", package_name="example", package_version="2.0")
    with zipfile.ZipFile(archive) as z:
        assert read_advisory(z, sha, f) is None
    # Unfixed interval is affected but has no fixed-version statement.
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("CVE-2099-0001.json", json.dumps({
            "id": "CVE-2099-0001",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "example"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [
                              {"introduced": "0"}, {"last_affected": "2.0"}]}]}]}))
    with zipfile.ZipFile(archive) as z:
        fact = read_advisory(z, sha, f)
        assert fact is not None and fact.fixed_boundary is None
        assert read_advisory(z, sha, replace(f, package_version="2.1")) is None
    assert root.exists()


def test_database_modified_after_staging_cannot_support_advisory_proof(tmp_path):
    root, _, _ = fixture_archive(tmp_path)
    out = tmp_path / "stage"
    records = stage_databases(root, out, ["PyPI"], DAY)
    assert unchanged_databases(out, records)
    archive = out / "osv-scalibr/PyPI/all.zip"
    archive.write_bytes(b"changed")
    assert not unchanged_databases(out, records)
