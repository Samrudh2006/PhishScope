"""A file that is not a message must not be packed as one.

The defect: fetch_modern_ham writes MANIFEST.jsonl beside the messages it kept, and the packer
took it as a message - modern_ham:MANIFEST.jsonl in the pack, scored as ham, which is why the
ablation's modern slice had 582 rows where the manifest lists 581. The mutation is the real
file the fetch writes, not an invented name.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishscope.corpus import _iter_dir  # noqa: E402


def test_a_manifest_beside_the_messages_is_not_a_message(tmp_path):
    (tmp_path / "list-user-2024-05-abc.eml").write_text("From: a@b\nSubject: x\n\nbody\n")
    (tmp_path / "MANIFEST.jsonl").write_text('{"sha256": "x"}\n')
    names = [name for name, _path in _iter_dir(str(tmp_path))]
    assert names == ["list-user-2024-05-abc.eml"], names


def test_a_message_with_no_extension_is_still_a_message(tmp_path):
    """SpamAssassin's corpus is extensionless; the rule must not throw those away."""
    (tmp_path / "0001.abcdef").write_text("From: a@b\nSubject: x\n\nbody\n")
    names = [name for name, _path in _iter_dir(str(tmp_path))]
    assert names == ["0001.abcdef"], names
