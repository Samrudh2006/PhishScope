"""Corpus loading, de-duplication and the dev/test split.

Sources are the public corpora listed in docs/DATASET.md:

* ``phishing_pot``  - 10,166 real phishing messages (rf-peixoto/phishing_pot)
* ``nazario``       - Jose Nazario's hand-classified phishing corpus (CC-BY-4.0)
* ``spamassassin``  - Apache SpamAssassin public corpus: ham, hard_ham, spam

Every file becomes one record with a label, a de-duplication key and a split
assignment. The split is grouped by (From domain, normalised subject) so that
near-identical campaign variants cannot sit on both sides of the dev/test line.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from . import intel
from .eml import _first_address, address_domain, decode_mime, parse_header_block, split_headers

DEFAULT_SOURCES = [
    {"name": "phishing_pot", "kind": "dir", "label": "phishing", "rel": "phishing_pot/email", "max_files": 6000},
    {"name": "nazario_0", "kind": "mbox", "label": "phishing", "rel": "phishing0.mbox"},
    {"name": "nazario_1", "kind": "mbox", "label": "phishing", "rel": "phishing1.mbox"},
    {"name": "nazario_2", "kind": "mbox", "label": "phishing", "rel": "phishing2.mbox"},
    {"name": "nazario_3", "kind": "mbox", "label": "phishing", "rel": "phishing3.mbox"},
    {"name": "nazario_2005", "kind": "mbox", "label": "phishing", "rel": "20051114.mbox"},
    {"name": "spamassassin_easy_ham", "kind": "dir", "label": "ham", "rel": "easy_ham"},
    {"name": "spamassassin_easy_ham_2", "kind": "dir", "label": "ham", "rel": "easy_ham_2"},
    {"name": "spamassassin_hard_ham", "kind": "dir", "label": "ham", "rel": "hard_ham"},
    {"name": "spamassassin_spam", "kind": "dir", "label": "spam", "rel": "spam"},
    {"name": "spamassassin_spam_2", "kind": "dir", "label": "spam", "rel": "spam_2"},
    # 2024-2026 public ASF mailing-list mail, held out as its own negative slice.
    {"name": "modern_ham", "kind": "dir", "label": "ham", "rel": "modern_ham"},
]


# A message directory can hold a file that is not a message. The modern-mail fetch writes
# MANIFEST.jsonl beside the .eml files it kept, and the packer took it as a message: it became
# modern_ham:MANIFEST.jsonl in the pack, was scored as ham, and made the modern slice 582 rows
# where the manifest says 581. A count disagreement that names itself in the row.
NOT_A_MESSAGE = re.compile(r"(^MANIFEST\b|\.[jJ][sS][oO][nN][lL]?$)")


def _iter_dir(path: str):
    for name in sorted(os.listdir(path)):
        if NOT_A_MESSAGE.search(name):
            continue
        full = os.path.join(path, name)
        if os.path.isfile(full):
            yield name, full


def _iter_mbox(path: str):
    """Split an mbox file on 'From ' lines at the start of a line."""
    with open(path, "rb") as fh:
        data = fh.read()
    chunks = re.split(rb"(?m)^From [^\n]*\n", data)
    for index, chunk in enumerate(chunks[1:], start=1):
        if chunk.strip():
            yield f"{os.path.basename(path)}#{index}", chunk


def _identity(raw: bytes) -> tuple[str, str, str]:
    """(from_address, from_domain, subject) from the raw header block only."""
    block, _body = split_headers(raw[:200_000])
    headers = parse_header_block(block)
    from_value = ""
    subject = ""
    for name, value in headers:
        low = name.lower()
        if low == "from" and not from_value:
            from_value = value
        elif low == "subject" and not subject:
            subject = value
    _display, addr = _first_address(from_value)
    addr = addr.lower()
    return addr, address_domain(addr), decode_mime(subject)


PREFIX_BYTES = 131_072


def read_prefix(path: str, limit: int = PREFIX_BYTES) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(limit)


def _dedupe_key(raw: bytes) -> str:
    """Hash of the parts that make two messages 'the same mail'.

    Computed over at most the first 256 KB of the message so that huge
    attachment payloads do not dominate corpus build time.
    """
    raw = raw[:PREFIX_BYTES]
    addr, _domain, subject = _identity(raw)
    body = raw.split(b"\n\n", 1)[-1]
    body = re.sub(rb"\s+", b" ", body)
    digest = hashlib.sha256()
    digest.update(addr.encode())
    digest.update(re.sub(r"\s+", " ", subject.lower()).encode())
    digest.update(hashlib.sha256(body).digest())
    return digest.hexdigest()


def _group_key(domain: str, subject: str) -> str:
    """Campaign-ish grouping so variants of one mail land on one side."""
    org = intel.registrable_domain(domain)
    subj = re.sub(r"[^a-z0-9 ]+", " ", subject.lower())
    subj = " ".join(subj.split()[:6])
    return hashlib.sha1(f"{org}|{subj}".encode()).hexdigest()[:16]


def _split_for(group: str) -> str:
    bucket = int(group[:8], 16) % 100
    return "dev" if bucket < 70 else "test"


def build_manifest(data_dir: str = "data/raw", out: str = "eval/corpus_manifest.json",
                   parts_dir: str = "eval/manifest_parts", force: bool = False) -> dict:
    """Build the manifest source by source, caching each source in its own file.

    A source that has already been processed is reused, so the build survives
    interruptions and re-runs cheaply.
    """
    os.makedirs(parts_dir, exist_ok=True)
    records: list[dict] = []
    seen: set[str] = set()
    sources: dict[str, dict] = {}

    for source in DEFAULT_SOURCES:
        part_path = os.path.join(parts_dir, f"{source['name']}.jsonl")
        if os.path.exists(part_path) and not force:
            part_records = []
            with open(part_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        part_records.append(json.loads(line))
            for record in part_records:
                if record["dedupe"] in seen:
                    continue
                seen.add(record["dedupe"])
                records.append(record)
            sources[source["name"]] = {"kept": len(part_records), "cached": True}
            continue

        path = os.path.join(data_dir, source["rel"])
        stats = {"seen": 0, "kept": 0, "duplicates": 0, "missing": not os.path.exists(path)}
        if stats["missing"]:
            sources[source["name"]] = stats
            continue
        iterator = _iter_mbox(path) if source["kind"] == "mbox" else _iter_dir(path)
        part_records = []
        with open(part_path, "w", encoding="utf-8") as part:
            for item_id, item in iterator:
                stats["seen"] += 1
                if source.get("max_files") and stats["kept"] >= source["max_files"]:
                    break
                if isinstance(item, str):
                    raw = read_prefix(item)
                    file_path = os.path.abspath(item)
                    message_index = None
                else:
                    raw = item
                    file_path = os.path.abspath(path)
                    message_index = int(item_id.split("#")[-1])
                key = _dedupe_key(raw)
                if key in seen:
                    stats["duplicates"] += 1
                    continue
                seen.add(key)
                addr, domain, subject = _identity(raw)
                group = _group_key(domain, subject)
                record = {
                    "id": f"{source['name']}:{item_id}",
                    "source": source["name"],
                    "label": source["label"],
                    "path": file_path,
                    "message_index": message_index,
                    "from_address": addr,
                    "from_domain": domain,
                    "group": group,
                    "split": _split_for(group),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "dedupe": key,
                }
                part_records.append(record)
                part.write(json.dumps(record) + "\n")
                stats["kept"] += 1
        records.extend(part_records)
        sources[source["name"]] = stats

    manifest = {
        "version": 1,
        "total": len(records),
        "labels": {
            "phishing": sum(1 for r in records if r["label"] == "phishing"),
            "spam": sum(1 for r in records if r["label"] == "spam"),
            "ham": sum(1 for r in records if r["label"] == "ham"),
        },
        "splits": {
            "dev": sum(1 for r in records if r["split"] == "dev"),
            "test": sum(1 for r in records if r["split"] == "test"),
        },
        "sources": sources,
        "records": records,
    }
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    return manifest


def load_manifest(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    return manifest["records"]


def read_record(record: dict) -> bytes:
    """Read the raw bytes for a manifest record (mbox records included)."""
    if record.get("message_index") is None:
        with open(record["path"], "rb") as fh:
            return fh.read()
    with open(record["path"], "rb") as fh:
        data = fh.read()
    chunks = re.split(rb"(?m)^From [^\n]*\n", data)
    index = record["message_index"]
    if 0 <= index < len(chunks):
        return chunks[index]
    return b""
