"""The score cache must resume by identity, not by row count.

Two failure modes are covered here, both of which silently corrupt a published
number rather than raising:

* ``score_pack.py`` used to resume by counting cache rows and skipping that many
  records in pack order. That assumes the cache is a prefix of the current pack
  order, which stops being true after a re-pack, a new source, or ``--only``.
* Rows carry the engine fingerprint that produced them. Ids are stable across
  engine changes, so an id-only cache would keep scores from an older analyser
  and report them as current.
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys

from phishscope.evaluate import ENGINE, fresh_ids, load_cache

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _write_pack(tmp_path, records):
    """Write a pack, index and summary in the format pack_corpus.py produces."""
    pack_dir = tmp_path / "pack"
    pack_dir.mkdir()
    summary = {}
    by_source: dict[str, list[dict]] = {}
    for record in records:
        by_source.setdefault(record["source"], []).append(record)

    for source, items in by_source.items():
        index = []
        offset = 0
        with open(pack_dir / f"{source}.pack", "wb") as fh:
            for item in items:
                raw = item["raw"]
                fh.write(struct.pack("<I", len(raw)))
                fh.write(raw)
                index.append({
                    "id": item["id"], "source": source, "label": item.get("label", "ham"),
                    "split": item.get("split", "test"), "offset": offset, "length": len(raw),
                    "from_address": "a@example.org", "from_domain": "example.org",
                    "subject": "test", "group": "g", "sha256": "0" * 64,
                })
                offset += 4 + len(raw)
        (pack_dir / f"{source}.index.json").write_text(json.dumps(index))
        summary[source] = {"name": source, "missing": False, "kept": len(items)}
    (pack_dir / "summary.json").write_text(json.dumps(summary))
    return pack_dir


def _run_score_pack(pack_dir, cache_path):
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "score_pack.py"),
         "--pack", str(pack_dir), "--cache", str(cache_path)],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in cache_path.read_text().splitlines() if line.strip()]


MESSAGE = b"From: Ana <ana@example.org>\nSubject: hi\n\nHello there.\n"


def _records():
    return [
        {"id": "s:a", "source": "s", "raw": MESSAGE + b"a"},
        {"id": "s:b", "source": "s", "raw": MESSAGE + b"b"},
        {"id": "s:c", "source": "s", "raw": MESSAGE + b"c"},
    ]


def test_resume_is_by_id_not_by_row_count(tmp_path):
    """A cache holding only the last record must not shift the resume point."""
    pack_dir = _write_pack(tmp_path, _records())
    cache = tmp_path / "scores.jsonl"
    cache.write_text(json.dumps({"id": "s:c", "engine": ENGINE, "source": "s",
                                 "label": "ham", "split": "test", "score": 0}) + "\n")

    rows = _run_score_pack(pack_dir, cache)
    ids = sorted(row["id"] for row in rows)
    assert ids == ["s:a", "s:b", "s:c"]
    assert sum(1 for row in rows if row["id"] == "s:c") == 1, "s:c must not be scored twice"
    assert all(row["engine"] == ENGINE for row in rows)


def test_engine_change_invalidates_the_cache(tmp_path):
    """Rows from a different engine are rescored, not reused."""
    pack_dir = _write_pack(tmp_path, _records())
    cache = tmp_path / "scores.jsonl"
    cache.write_text("\n".join(
        json.dumps({"id": record["id"], "engine": "deadbeefcafe", "source": "s",
                    "label": "ham", "split": "test", "score": 0})
        for record in _records()) + "\n")

    rows = _run_score_pack(pack_dir, cache)
    assert len(rows) == 3, "the run compacts stale rows away instead of keeping both generations"
    assert all(row["engine"] == ENGINE for row in rows)
    assert sorted(row["id"] for row in rows) == ["s:a", "s:b", "s:c"]


def test_fresh_ids_ignores_other_engines_and_missing_stamps(tmp_path):
    cache = tmp_path / "scores.jsonl"
    cache.write_text("\n".join([
        json.dumps({"id": "a", "engine": ENGINE}),
        json.dumps({"id": "b", "engine": "000000000000"}),
        json.dumps({"id": "c"}),
    ]) + "\n")
    assert fresh_ids(str(cache)) == {"a"}


def test_compact_rewrites_the_cache_to_one_row_per_id(tmp_path):
    cache = tmp_path / "scores.jsonl"
    cache.write_text("\n".join([
        json.dumps({"id": "a", "engine": "000000000000", "score": 1}),
        json.dumps({"id": "a", "engine": ENGINE, "score": 2}),
    ]) + "\n")
    from scripts.score_pack import compact
    before, after = compact(str(cache))
    assert (before, after) == (2, 1)
    assert load_cache(str(cache))[0]["score"] == 2


def test_load_cache_keeps_the_newest_row_per_id(tmp_path):
    cache = tmp_path / "scores.jsonl"
    cache.write_text("\n".join([
        json.dumps({"id": "a", "engine": ENGINE, "score": 1}),
        json.dumps({"id": "a", "engine": ENGINE, "score": 99}),
        json.dumps({"id": "b", "engine": "000000000000", "score": 5}),
    ]) + "\n")
    rows = load_cache(str(cache))
    assert [(row["id"], row["score"]) for row in rows] == [("a", 99)]
