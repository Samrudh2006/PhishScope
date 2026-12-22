"""The score cache must resume on message id, not on how many rows it holds.

A count assumes the cache is a prefix of the pack order. Re-pack, add a source
or run with --only and the resumed run skips messages it never scored and
re-scores ones it already did. This builds a three-message pack, removes the
first row from the cache, and checks the next run scores exactly that message.
"""

import json
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MESSAGES = [
    ("m1", "From: a@example.com\r\nSubject: one\r\n\r\nhello\r\n"),
    ("m2", "From: b@example.com\r\nSubject: two\r\n\r\nbuy now\r\n"),
    ("m3", "From: c@example.com\r\nSubject: three\r\n\r\nhi\r\n"),
]


def build_pack(root):
    pack_dir = os.path.join(root, "pack")
    os.makedirs(pack_dir, exist_ok=True)
    index = []
    offset = 0
    with open(os.path.join(pack_dir, "src.pack"), "wb") as handle:
        for message_id, raw in MESSAGES:
            payload = raw.encode()
            handle.write(struct.pack("<I", len(payload)))
            handle.write(payload)
            index.append(
                {
                    "offset": offset,
                    "id": message_id,
                    "source": "src",
                    "label": "ham",
                    "split": "test",
                    "from_domain": "example.com",
                    "subject": message_id,
                }
            )
            offset += 4 + len(payload)
    with open(os.path.join(pack_dir, "src.index.json"), "w", encoding="utf-8") as handle:
        json.dump(index, handle)
    with open(os.path.join(pack_dir, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump({"src": {"missing": False}}, handle)
    return pack_dir


def run_score(pack_dir, cache_path):
    env = dict(os.environ, PYTHONPATH=REPO)
    completed = subprocess.run(
        [sys.executable, os.path.join(REPO, "scripts", "score_pack.py"), "--pack", pack_dir, "--cache", cache_path],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return completed.stdout


def cache_ids(cache_path):
    with open(cache_path, "r", encoding="utf-8") as handle:
        return [json.loads(line)["id"] for line in handle if line.strip()]


def test_resume_scores_only_the_missing_message(tmp_path):
    pack_dir = build_pack(str(tmp_path))
    cache = str(tmp_path / "scores.jsonl")

    run_score(pack_dir, cache)
    assert sorted(cache_ids(cache)) == ["m1", "m2", "m3"]

    rows = cache_ids(cache)
    with open(cache, "w", encoding="utf-8") as handle:
        for message_id in rows[1:]:  # drop the first row: no longer a prefix
            handle.write(json.dumps({"id": message_id}) + "\n")

    run_score(pack_dir, cache)
    ids = cache_ids(cache)
    assert sorted(ids) == ["m1", "m2", "m3"], ids
    assert len(ids) == len(set(ids)), "no message may be scored twice"


def test_second_run_on_a_complete_cache_writes_nothing(tmp_path):
    pack_dir = build_pack(str(tmp_path))
    cache = str(tmp_path / "scores.jsonl")

    run_score(pack_dir, cache)
    before = cache_ids(cache)
    run_score(pack_dir, cache)
    assert cache_ids(cache) == before
