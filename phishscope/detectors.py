"""Analyst-authored detectors: the file the console hands you, read by the engine.

The console's authoring view writes a JSON detector and hands the analyst the
file plus the command to commit it. This module is what makes that file real: it
loads a directory of them, validates each one, and applies it to an analysis, so
a detector that is saved is a detector that runs - in CI, on the next message,
without a second implementation living in the browser.

A detector names evidence codes the analyser emits and a score floor:

    {
      "version": 1,
      "name": "Credential ask on a brand-new domain",
      "codes": ["credential_request", "brand_lookalike_host"],
      "require_all": true,
      "min_score": 50,
      "note": "why this combination is worth an alert"
    }

It is a routing rule, not a model: it never changes the verdict the analyser
produced, it only says whether this finding is one the analyst's team wants to
see. That is deliberate - a hand-written rule that silently re-scored messages
would make the measured numbers in the README stop describing the engine.
"""

from __future__ import annotations

import json
import os
import re

DETECTOR_VERSION = 1
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9 -]{2,80}$", re.IGNORECASE)
CODE_RE = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
ALLOWED = {"version", "name", "codes", "require_all", "min_score", "note", "author"}


def validate(detector: dict) -> list[str]:
    """Problems with one detector, as strings. Empty list means it passed."""
    problems: list[str] = []
    if not isinstance(detector, dict):
        return ["detector is not an object"]
    unknown = sorted(set(detector) - ALLOWED)
    if unknown:
        problems.append(f"unknown fields: {unknown}")
    if detector.get("version") != DETECTOR_VERSION:
        problems.append(f"version must be {DETECTOR_VERSION}")
    name = str(detector.get("name", "")).strip()
    if not name:
        problems.append("name is required")
    elif not NAME_RE.match(name):
        problems.append("name must be 3-80 characters of letters, digits, spaces or hyphens")
    codes = detector.get("codes")
    if not isinstance(codes, list) or not codes:
        problems.append("codes must be a non-empty list")
    else:
        for code in codes:
            if not isinstance(code, str) or not CODE_RE.match(code):
                problems.append(f"not an evidence code: {code!r}")
        if len(set(codes)) != len(codes):
            problems.append("codes contains duplicates")
    if not isinstance(detector.get("require_all", False), bool):
        problems.append("require_all must be true or false")
    floor = detector.get("min_score", 0)
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 100:
        problems.append("min_score must be an integer from 0 to 100")
    note = detector.get("note", "")
    if note and (not isinstance(note, str) or len(note) > 400):
        problems.append("note must be a string of at most 400 characters")
    return problems


def slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")
    return (base or "detector")[:60]


def apply(detector: dict, analysis) -> dict:
    """Does this analysis trip the detector, and why."""
    problems = validate(detector)
    if problems:
        return {"name": detector.get("name", ""), "matched": False,
                "problems": problems, "codes_matched": [], "codes_missing": []}
    codes = [finding.code for finding in analysis.findings]
    wanted = list(detector["codes"])
    matched = [code for code in wanted if code in codes]
    missing = [code for code in wanted if code not in codes]
    require_all = bool(detector.get("require_all", False))
    code_gate = len(matched) == len(wanted) if require_all else bool(matched)
    score_gate = int(analysis.score) >= int(detector.get("min_score", 0))
    reasons = []
    if not code_gate:
        reasons.append(
            "missing evidence: " + ", ".join(missing) if require_all else "none of the named evidence fired"
        )
    if not score_gate:
        reasons.append(f"score {analysis.score} is below the floor of {detector['min_score']}")
    return {
        "name": detector["name"],
        "matched": code_gate and score_gate,
        "codes_matched": matched,
        "codes_missing": missing,
        "reasons": reasons,
        "score": int(analysis.score),
        "slug": slug(detector["name"]),
    }


def load_dir(path: str) -> tuple[list[dict], list[tuple[str, list[str]]]]:
    """Every detector in a directory, plus the ones that failed validation."""
    good: list[dict] = []
    bad: list[tuple[str, list[str]]] = []
    if not os.path.isdir(path):
        return good, [(path, ["not a directory"])]
    for name in sorted(os.listdir(path)):
        if not name.endswith(".json"):
            continue
        full = os.path.join(path, name)
        try:
            with open(full, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, json.JSONDecodeError) as error:
            bad.append((full, [f"could not read: {error}"]))
            continue
        problems = validate(payload)
        if problems:
            bad.append((full, problems))
        else:
            good.append(payload)
    return good, bad


def run(detectors: list[dict], analysis) -> list[dict]:
    rows = [apply(detector, analysis) for detector in detectors]
    return [row for row in rows if row.get("matched")]
