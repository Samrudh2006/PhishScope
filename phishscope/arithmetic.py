"""How the evidence contributions become the 0-100 score, in one place for every surface.

The console, the exported ticket, the CLI and the markdown report all print the same three
numbers - the contributions, the intercept, and the raw logit the scale maps - and they print
them from here, so a change to the bridge moves every surface at once instead of leaving a
sentence behind that describes the previous model.

The scale is read from the engine rather than restated: the span and the three anchors come from
``scoring.score_from_logit``, the ceilings from ``evidence_ceiling`` and ``finalize_score`` with
the input that triggers each branch, and the thresholds from the fitted weights file.
``docs/data/score_scale.json`` is the page's copy of :func:`scale`, rendered by
``scripts/build_score_arithmetic.py``, and ``scripts/check_arithmetic_surfaces.py`` refuses a
terminal or a report that disagrees with it on the numbers.

Two renderings, on purpose. :func:`sentence` is the document sentence the console, the ticket and
the markdown report carry. :func:`terminal_lines` is the same numbers in short lines, because a
terminal has no wrapping help: a sentence that reads well in the console wraps into porridge in a
pipe, so the terminal degrades to its own shape rather than to broken lines. The record says so,
and the check compares the numbers, not the prose.
"""

from __future__ import annotations

import os
import textwrap

from . import scoring

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCALE_RECORD = os.path.join(ROOT, "docs", "data", "score_scale.json")

TERMINAL_INDENT = " " * 14


def scale() -> dict:
    """The bridge as data, obtained by asking the engine rather than by restating it."""
    from .analyzer import __version__ as engine_version

    model = scoring.load_model()
    if not model:
        raise RuntimeError("phishscope/weights.json is missing: the fitted path is the one every "
                           "surface renders, so there is no bridge to describe")
    span = scoring.LOGIT_SPAN
    Finding = scoring.Finding
    thresholds = model.get("thresholds", {})
    return {
        "what": "how the per-finding contributions become the 0-100 score the console prints. "
                "Rendered from phishscope/scoring.py by scripts/build_score_arithmetic.py; do not "
                "edit by hand.",
        "model": "fitted",
        "engine_version": engine_version,
        "model_digest": scoring.model_digest(),
        "logit_span": span,
        "anchors": {
            "at_minus_span": scoring.score_from_logit(-span),
            "at_zero": scoring.score_from_logit(0.0),
            "at_plus_span": scoring.score_from_logit(span),
        },
        "map": "score = round(100 * (clamp(raw, -span, +span) + span) / (2 * span))",
        "thresholds": {
            "malicious": thresholds.get("malicious", scoring.VERDICT_MALICIOUS),
            "suspicious": thresholds.get("suspicious", scoring.VERDICT_SUSPICIOUS),
        },
        "ceilings": {
            "no_substantive_evidence": scoring.evidence_ceiling([], model),
            "only_no_evidence_codes": scoring.evidence_ceiling(
                [Finding("empty_body", "", 1, "content")], model),
            "bulk_marketing_no_anchor": scoring.finalize_score({"bulk_marketing"}, 999.0, model),
        },
        "anchor_codes": sorted(scoring.ANCHOR_CODES),
        "no_evidence_codes": sorted(scoring.NO_EVIDENCE_CODES),
        "provenance": "phishscope/scoring.py: LOGIT_SPAN, score_from_logit, finalize_score, "
                      "evidence_ceiling, ANCHOR_CODES, NO_EVIDENCE_CODES; thresholds from "
                      "phishscope/weights.json",
        "not_covered": "the hand-weights fallback, which maps a capped point total through "
                       "100*(1-exp(-raw/52)); every surface renders no arithmetic line when the "
                       "analysis says its model is not the fitted one",
    }


def _n(value: float) -> str:
    """A number at the precision the record publishes, without trailing zeros.

    The reader is going to add these, so they have to add up as printed: three decimals is what
    the record carries, and 17.500 is written 17.5 because that is how a person writes it.
    """
    text = "%.3f" % float(value)
    text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _direction(finding) -> str:
    if isinstance(finding, dict):
        if finding.get("direction"):
            return finding["direction"]
        contribution = float(finding.get("contribution") or 0)
        points = finding.get("points") or 0
    else:
        if getattr(finding, "direction", None):
            return finding.direction
        contribution = float(getattr(finding, "contribution", 0) or 0)
        points = getattr(finding, "points", 0) or 0
    if contribution < 0 or (contribution == 0 and points < 0):
        return "against"
    if contribution == 0 and points == 0:
        return "neutral"
    return "for"


def _code(finding) -> str:
    return finding.get("code", "") if isinstance(finding, dict) else getattr(finding, "code", "")


def _contribution(finding) -> float:
    return float((finding.get("contribution") if isinstance(finding, dict)
                  else getattr(finding, "contribution", 0)) or 0)


def describe(score_detail: dict, score: int, findings) -> dict | None:
    """The arithmetic for one message, or None when this is not the bridge that produced it.

    None is the honest answer for an analysis the fitted model did not score: the hand-weights
    fallback maps a capped point total through a different curve, and a sentence built on this
    one would describe a model the reader is not looking at.
    """
    record = scale()
    detail = score_detail or {}
    if detail.get("model") and detail["model"] != record["model"]:
        return None
    for field in ("raw_points", "intercept", "contributions_total"):
        if detail.get(field) is None:
            return None
    span = float(record["logit_span"])
    contributions = float(detail["contributions_total"])
    intercept = float(detail["intercept"])
    raw = round(contributions + intercept, 3)
    clamped = max(-span, min(span, raw))
    linear = int(round(100 * (clamped + span) / (2 * span)))
    rows = [round(_contribution(f), 2) for f in (findings or [])]
    described = {
        "contributions": contributions,
        "column_sum": round(sum(rows), 2),
        "row_count": len(rows),
        "intercept": intercept,
        "raw": raw,
        "span": span,
        "linear": linear,
        "score": int(score),
        "ceiling": None,
    }
    if described["score"] < linear:
        described["ceiling"] = _ceiling(described, findings or [], record)
    return described


def _ceiling(m: dict, findings, record: dict) -> dict:
    thresholds = record["thresholds"]
    ceilings = record["ceilings"]
    no_evidence = set(record["no_evidence_codes"])
    anchors = set(record["anchor_codes"])
    argued = [f for f in findings if _direction(f) == "for"]
    if not argued:
        return {"why": "no signal argues for risk, and the suspicious threshold is %s, less one"
                       % _n(thresholds["suspicious"]),
                "value": ceilings["no_substantive_evidence"]}
    if all(_code(f) in no_evidence for f in argued):
        return {"why": "the only signal is that the message has no body, and the malicious "
                       "threshold is %s, less one" % _n(thresholds["malicious"]),
                "value": ceilings["only_no_evidence_codes"]}
    if any(_code(f) == "bulk_marketing" for f in findings) and not any(
            _code(f) in anchors for f in findings):
        return {"why": "the message is bulk marketing with nothing anchoring it to a false "
                       "identity or a failed check, and the malicious threshold is %s, less one"
                       % _n(thresholds["malicious"]),
                "value": ceilings["bulk_marketing_no_anchor"]}
    return {"why": "a ceiling this build cannot name from the record", "value": m["score"]}


def _clause(m: dict) -> str:
    if m["row_count"] and abs(m["column_sum"] - m["contributions"]) >= 0.005:
        return (" (the evidence rows are rounded to two decimals, so adding them gives %s)"
                % _n(m["column_sum"]))
    return ""


def sentence(analysis) -> str:
    """The document sentence, word for word what the console and the ticket print."""
    m = describe(getattr(analysis, "score_detail", None), analysis.score, analysis.findings)
    if not m:
        return ""
    head = ("%s in contributions%s plus an intercept of %s gives %s raw"
            % (_n(m["contributions"]), _clause(m), _n(m["intercept"]), _n(m["raw"])))
    span_text = "the scale runs linearly from -%s to +%s" % (_n(m["span"]), _n(m["span"]))
    if m["ceiling"]:
        return ("%s; %s and maps that to %d/100, but %s, so the score is held at %d."
                % (head, span_text, m["linear"], m["ceiling"]["why"], m["score"]))
    if m["raw"] > m["span"]:
        return ("%s; %s, so that is above the top of the scale and the score is %d/100 - the top "
                "of the scale, not a percentage." % (head, span_text, m["score"]))
    if m["raw"] < -m["span"]:
        return ("%s; %s, so that is below the bottom of the scale and the score is %d/100."
                % (head, span_text, m["score"]))
    return ("%s; %s, so the score is %d/100 - the position on that scale, not a percentage."
            % (head, span_text, m["score"]))


def terminal_lines(analysis, width: int = 80) -> list[str]:
    """The same numbers in short lines, because a pipe has no wrapping help."""
    m = describe(getattr(analysis, "score_detail", None), analysis.score, analysis.findings)
    if not m:
        return []
    lines = ["arithmetic  : %s contributions + %s intercept = %s raw"
             % (_n(m["contributions"]), _n(m["intercept"]), _n(m["raw"]))]
    if _clause(m):
        lines.append(TERMINAL_INDENT + "the rows print rounded to 2dp; adding them gives %s"
                     % _n(m["column_sum"]))
    lines.append(TERMINAL_INDENT + "score = raw clamped to -%s..+%s, mapped linearly to 0..100"
                 % (_n(m["span"]), _n(m["span"])))
    if m["ceiling"]:
        lines.append(TERMINAL_INDENT + "the score is held at %d: %s"
                     % (m["score"], m["ceiling"]["why"]))
    elif m["raw"] > m["span"]:
        lines.append(TERMINAL_INDENT + "raw is above +%s: %d is the top of the scale, not a "
                     "percentage" % (_n(m["span"]), m["score"]))
    elif m["raw"] < -m["span"]:
        lines.append(TERMINAL_INDENT + "raw is below -%s, the bottom of the scale"
                     % _n(m["span"]))
    else:
        lines.append(TERMINAL_INDENT + "%d is the position on that scale, not a percentage"
                     % m["score"])
    wrapped: list[str] = []
    for line in lines:
        if len(line) <= width:
            wrapped.append(line)
            continue
        head = line[:len(line) - len(line.lstrip())]
        wrapped.extend(textwrap.wrap(line.strip(), width=width,
                                     subsequent_indent=head + "  ") or [line])
    return wrapped
