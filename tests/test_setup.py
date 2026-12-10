"""Basic checks for the development environment and package installation."""

import sys
from importlib import import_module
from importlib.metadata import version


def test_python_version():
    assert (3, 11) <= sys.version_info[:2] < (3, 16)


def test_package_import():
    assert import_module("opensecgate").__name__ == "opensecgate"
    assert import_module("opensecgate.adapters").__name__ == "opensecgate.adapters"
    assert version("opensecgate")
