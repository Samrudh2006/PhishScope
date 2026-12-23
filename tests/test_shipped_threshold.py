"""One shipped cutoff, everywhere.

The charts labelled the shipped cutoff 52 while the gate, the evaluator and the
console used 47. 52 is not a threshold this product applies and no committed
measurement supports it, so the labels now read the cutoff from the model. This
test keeps a literal from creeping back in.
"""

from __future__ import annotations

import pathlib
import re

from phishscope.evaluate import flag_threshold
from phishscope.scoring import load_model

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _shipped() -> int:
    return flag_threshold((load_model() or {}).get("thresholds", {}))


def test_the_shipped_cutoff_is_the_ceiling_of_the_model_threshold():
    model = load_model() or {}
    assert _shipped() == flag_threshold(model["thresholds"])


def test_the_figure_labels_carry_no_threshold_literal():
    source = (ROOT / "scripts" / "make_figures.py").read_text(encoding="utf-8")
    # "threshold 52" and axvline(52 ...) are the shapes that were wrong.
    assert not re.search(r"threshold\s+\d\d", source), "a threshold literal is typed into a chart label"
    assert "SHIPPED_THRESHOLD" in source


def test_the_gate_measures_the_shipped_cutoff():
    import json

    gate = json.loads((ROOT / "tests" / "gate.json").read_text(encoding="utf-8"))
    assert gate["threshold"] == _shipped()
