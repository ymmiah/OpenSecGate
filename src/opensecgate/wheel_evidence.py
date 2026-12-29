"""Read package-to-import mappings from operator-trusted pure Python wheel metadata."""
import email
import hashlib
import json
import re
import zipfile

from packaging.utils import InvalidWheelFilename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from ._bounded_io import read_bounded_bytes
from .cli_inputs import safe_path
from .dependency_context import _json_object, _pypi_name, _reject_constant

_MAX_WHEEL = 32 * 1024 * 1024
_FILE = re.compile(r"[A-Za-z0-9_.+-]{1,200}\.whl")
_SHA = re.compile(r"[0-9a-f]{64}")


def _read_metadata(data, name, version):
    import io

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) > 10000 or len({row.filename for row in infos}) != len(infos):
            raise ValueError
        records = [item for item in infos
                   if item.filename.endswith(".dist-info/METADATA")
                   and item.filename.count("/") == 1]
        if len(records) != 1 or records[0].file_size > 1024 * 1024:
            raise ValueError
        meta = email.message_from_bytes(archive.read(records[0]))
        if (_pypi_name(meta["Name"]) != name or Version(meta["Version"]) != version):
            raise ValueError
        modules = set()
        for info in infos:
            parts = info.filename.split("/")
            if len(parts) == 1 and parts[0].endswith(".py"):
                modules.add(parts[0][:-3])
            elif len(parts) == 2 and parts[1] == "__init__.py":
                modules.add(parts[0])
        modules = {value for value in modules if value.isidentifier() and value.isascii()}
        top = records[0].filename.rsplit("/", 1)[0] + "/top_level.txt"
        try:
            item = archive.getinfo(top)
        except KeyError:
            pass
        else:
            if item.file_size > 65536:
                raise ValueError
            declared = set(archive.read(item).decode("utf-8").splitlines())
            if not declared or not declared <= modules:
                raise ValueError
            modules = declared
        if not modules:
            raise ValueError
        return tuple(sorted(modules))


def verified_wheel_modules(root, wanted):
    """Use exact version pure-Python wheel content, never import or install it."""
    if not root.exists():
        return {}, ()
    try:
        raw = read_bounded_bytes(safe_path(root / "manifest.json"), 262144)
        if len(raw) > 262144:
            raise ValueError
        doc = json.loads(raw, object_pairs_hook=_json_object, parse_constant=_reject_constant)
        if (type(doc) is not dict or set(doc) != {"schema_version", "wheels"}
                or type(doc["schema_version"]) is not int or doc["schema_version"] != 1
                or type(doc["wheels"]) is not list or len(doc["wheels"]) > 64):
            raise ValueError
    except (ValueError, OSError, TypeError, RecursionError):
        return {}, ()
    found = {}
    records = []
    for row in doc["wheels"]:
        try:
            if (type(row) is not dict or set(row) != {"file", "sha256"}
                    or type(row["file"]) is not str or not _FILE.fullmatch(row["file"])
                    or type(row["sha256"]) is not str or not _SHA.fullmatch(row["sha256"])):
                raise ValueError
            name, version, _, tags = parse_wheel_filename(row["file"])
            name = _pypi_name(name)
            if not tags or any(tag.abi != "none" or tag.platform != "any" for tag in tags):
                continue
            keys = [key for key in wanted if key[0] == name and Version(key[1]) == version]
            if not keys:
                continue
            data = read_bounded_bytes(safe_path(root / row["file"]), _MAX_WHEEL)
            if len(data) > _MAX_WHEEL or hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ValueError
            modules = _read_metadata(data, name, version)
            for key in keys:
                found.setdefault(key, set()).add(modules)
            records.append({"distribution": name, "version": str(version),
                            "sha256": row["sha256"], "modules": list(modules)})
        except (ValueError, OSError, TypeError, AttributeError, KeyError,
                InvalidVersion, InvalidWheelFilename, zipfile.BadZipFile, RecursionError):
            continue
    # A distribution-wide mapping is safe only if every pinned local version
    # has the same verified pure-wheel import names.
    result = {}
    for name in sorted({key[0] for key in wanted}):
        keys = [key for key in wanted if key[0] == name]
        values = [found.get(key, set()) for key in keys]
        if all(len(value) == 1 for value in values) and len(set.union(*values)) == 1:
            result[name] = next(iter(values[0]))
    return result, tuple(sorted(records, key=lambda row: (
        row["distribution"], row["version"], row["sha256"]
    )))
