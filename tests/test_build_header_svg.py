"""The header generator's refusals, which are the part that stops a wrong redraw.

check_header_svg covers the output: the drawn numbers match results/figures.json. It cannot
cover the two ways a generator goes wrong quietly - redrawing the wrong cell when the layout
has changed, and picking one of two identical text nodes. Both have to stop the run instead,
so both are exercised here.
"""

from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from build_header_svg import expected_figures, redraw  # noqa: E402

FIGURES = {
    "Precision": "0.953", "Held-out messages": "5,112", "Held-out ham messages": "1,475",
    "Ham flagged": "1.90%", "Ham flagged, count": "28",
    "Cross-corpus AUC, Nazario to phishing_pot": "0.649",
    "Cross-corpus AUC, phishing_pot to Nazario": "0.851",
}


def svg_with(texts: list[str]) -> str:
    body = "".join("<text x='0' y='%d'>%s</text>" % (i * 10, text) for i, text in enumerate(texts))
    return "<svg>%s</svg>" % body


class RedrawRefusesRatherThanGuesses(unittest.TestCase):
    def test_a_layout_change_stops_the_run(self):
        """Fewer drawn figures than templates means the header was restructured. Redrawing by
        position would put the right number in the wrong place, which looks generated."""
        short = svg_with(["0.953", "PRECISION ON 5,112 MESSAGES"])
        with self.assertRaises(SystemExit) as caught:
            redraw(short, FIGURES)
        self.assertIn("would be a guess", str(caught.exception))

    def test_an_ambiguous_text_node_stops_the_run(self):
        """A number drawn twice is a header with two places for it, and this cannot know which
        one the template means."""
        current = expected_figures(FIGURES)
        current[1] = "0.953"  # the same number drawn in two places, same count of nodes
        doubled = svg_with(current)
        with self.assertRaises(SystemExit) as caught:
            redraw(doubled, FIGURES)
        self.assertIn("appears", str(caught.exception))

    def test_a_moved_figure_is_redrawn_and_named(self):
        current = expected_figures(FIGURES)
        moved = dict(FIGURES, Precision="0.999")
        redrawn, changes = redraw(svg_with(current), moved)
        self.assertEqual(changes, [("0.953", "0.999")])
        self.assertIn(">0.999<", redrawn)

    def test_a_matching_header_is_left_alone(self):
        current = expected_figures(FIGURES)
        redrawn, changes = redraw(svg_with(current), FIGURES)
        self.assertEqual(changes, [])
        self.assertEqual(redrawn, svg_with(current))


if __name__ == "__main__":
    unittest.main()
