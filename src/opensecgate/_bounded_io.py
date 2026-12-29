"""Bounded regular-file input shared by local evidence readers."""

import os
import stat
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def open_regular_binary(path: str | Path):
    """Open a regular file, rejecting special-file replacements before reading."""
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Input must be a regular file")
    # A path can change after stat. On platforms supporting it, nonblocking
    # open prevents a replacement FIFO from stalling the reader.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Input must be a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def read_bounded_bytes(path: str | Path, max_bytes: int) -> bytes:
    """Read at most max_bytes plus one byte, leaving oversize classification to caller."""
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("Input limit must be a nonnegative byte count")
    with open_regular_binary(path) as stream:
        return stream.read(max_bytes + 1)
