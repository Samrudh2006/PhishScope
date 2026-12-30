"""Apply the assigned palette to PhishScope: mustard and white.

His instruction, verbatim: "PhishScope - mustard and white", light theme by default, no dark
colours, accent where something happens. The pages were paper-white with a navy topbar and
navy controls, which is a neutral family with a cool accent - a neighbour's palette, not this
one. This rewrites the tokens and the literals that carry colour, then reports the contrast
of every pair a reader actually reads.
"""

import re
try:
    from phishscope.atomic_io import write_text
except ImportError:  # run from scripts/ with the package not yet on the path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from phishscope.atomic_io import write_text

# The palette. Ground, surface, ink, rule, accent, and one state colour per verdict.
PALETTE = {
    "--paper": "#fffdf7",       # ground: white, warmed a little toward mustard
    "--paper-2": "#fdf7e8",     # recessed surface
    "--surface": "#ffffff",     # raised surface (cards, panels)
    "--ink": "#221a0b",         # text: a warm near-black, not a blue-black
    "--ink-2": "#4b4026",
    "--ink-3": "#6d6045",
    "--line": "#e7d9ae",        # rules: mustard-tinted, visible without shouting
    "--line-2": "#f2e9cf",
    "--mustard": "#e8b119",     # the accent as a fill
    "--mustard-deep": "#8a6508",  # the accent as text on white: readable, same hue
    "--mustard-soft": "#fdf0c4",
    "--navy": "#221a0b",        # kept as a token name so nothing silently loses its colour;
    "--navy-2": "#3a2f14",      # it now means ink, because a navy bar is not this palette
    "--stamp-red": "#a3231f",
    "--stamp-red-bg": "#fbeceb",
    "--stamp-amber": "#8a6508",
    "--stamp-amber-bg": "#fdf0c4",
    "--stamp-green": "#2f5d46",
    "--stamp-green-bg": "#eaf2ec",
    "--focus": "#8a6508",
}

LITERALS = {
    # index.html carries its colours inline; map each to the palette rather than leave a
    # second, quieter palette beside the first.
    "#f7f4ec": "#fdf7e8",
    "#fffdf8": "#fffdf7",
    "#fbf8f1": "#ffffff",
    "#ddd6c8": "#e7d9ae",
    "#b9ae98": "#c9b98c",
    "#8a5a2b": "#8a6508",
    "#8a2f1d": "#a3231f",
    "#67665c": "#6d6045",
    "#4A3560": "#5a4a1f",
    "#4a3560": "#5a4a1f",
    "#33322a": "#3a3018",
    "#1b3a6b": "#221a0b",
    "#14140e": "#221a0b",
    "#f4f1ea": "#fffdf7",
    "#0b1524": "#e7d9ae",
}


def rewrite_css(path: str) -> None:
    s = open(path).read()
    for name, value in PALETTE.items():
        s = re.sub(r"(%s:\s*)#[0-9a-fA-F]{3,8}" % re.escape(name), r"\g<1>" + value, s)
    # the topbar was a dark bar; in a light palette it is white with a mustard rule
    s = s.replace("background: var(--navy);\n  color: #f4f1ea;\n  border-bottom: 1px solid #0b1524;",
                  "background: var(--surface);\n  color: var(--ink);\n  border-bottom: 2px solid var(--mustard);")
    s = s.replace("background: var(--navy); color: #f4f1ea;", "background: var(--ink); color: var(--paper);")
    write_text(path, s)
    print("rewrote", path)


def rewrite_html(path: str) -> None:
    s = open(path).read()
    for old, new in LITERALS.items():
        s = s.replace(old, new)
        s = s.replace(old.upper(), new)
    write_text(path, s)
    print("rewrote", path)


def luminance(hex_colour: str) -> float:
    h = hex_colour.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    channel = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * channel[0] + 0.7152 * channel[1] + 0.0722 * channel[2]


def contrast(a: str, b: str) -> float:
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


if __name__ == "__main__":
    rewrite_css("docs/styles.css")
    rewrite_html("docs/index.html")

    pairs = [
        ("body text", PALETTE["--ink"], PALETTE["--paper"]),
        ("secondary text", PALETTE["--ink-2"], PALETTE["--paper"]),
        ("muted text", PALETTE["--ink-3"], PALETTE["--paper"]),
        ("accent text", PALETTE["--mustard-deep"], PALETTE["--paper"]),
        ("accent text on card", PALETTE["--mustard-deep"], PALETTE["--surface"]),
        ("ink on accent fill", PALETTE["--ink"], PALETTE["--mustard"]),
        ("malicious stamp", PALETTE["--stamp-red"], PALETTE["--stamp-red-bg"]),
        ("suspicious stamp", PALETTE["--stamp-amber"], PALETTE["--stamp-amber-bg"]),
        ("benign stamp", PALETTE["--stamp-green"], PALETTE["--stamp-green-bg"]),
        ("rule against ground", PALETTE["--line"], PALETTE["--paper"]),
    ]
    worst = 99.0
    for name, fg, bg in pairs:
        ratio = contrast(fg, bg)
        worst = min(worst, ratio)
        flag = "ok " if ratio >= 4.5 else ("large-text only" if ratio >= 3.0 else "FAIL")
        print(f"{name:22s} {fg} on {bg}  {ratio:5.2f}:1  {flag}")
    print(f"worst text pair {worst:.2f}:1")
