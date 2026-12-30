"""Write a file so that a killed run cannot leave half of it behind.

A page written with open(path, "w") is truncated the moment it is opened. If the run dies
between that and the last write - an interrupt, a full disk, a kill - what is left on disk is a
prefix of the new text: a page that still draws its header and has lost its footer and its
console script. That state is worse than an empty file, because it is plausible. It renders, it
has numbers on it, and nothing in the repository says the tail is missing.

So every generated file is written to a temporary file beside its target, flushed to disk, and
moved onto the target with os.replace, which is atomic on the same filesystem: a reader sees the
old file or the new one, never a mixture, and a killed run leaves the old file in place and one
temporary file to clean up.
"""

from __future__ import annotations

import json
import os
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def atomic_write(path: str, data: bytes) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".atomic-", suffix=".part")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def write_text(path: str, text: str, encoding: str = "utf-8") -> None:
    atomic_write(path, text.encode(encoding))


def write_json(path: str, payload, indent: int = 1, sort_keys: bool = True) -> None:
    write_text(path, json.dumps(payload, indent=indent, sort_keys=sort_keys) + "\n")
