"""Build a short walkthrough video from real captures.

Every frame is either a real screenshot taken from the running console or a
caption slide rendered in the same palette. No mockups.

    python3 scripts/make_walkthrough.py

Output: docs/walkthrough.mp4 (1280x720, ~2m40s)
"""

from __future__ import annotations

import json
import os
import subprocess

from PIL import Image, ImageDraw, ImageFont

PAPER = (251, 250, 247)
INK = (16, 27, 45)
INK3 = (91, 106, 128)
RED = (180, 35, 24)
LINE = (217, 213, 203)
W, H = 1280, 720
OUT = "/tmp/walkthrough"
IMG = "docs/img"

FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def caption_slide(title, lines, accent=INK, footer=None):
    img = Image.new("RGB", (W, H), PAPER)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 8], fill=accent)
    y = 150
    d.text((80, y), title, font=font(FONT_BOLD, 44), fill=INK)
    y += 78
    for line in lines:
        d.text((80, y), line, font=font(FONT, 26), fill=INK3)
        y += 42
    if footer:
        d.text((80, H - 70), footer, font=font(FONT_MONO, 20), fill=INK3)
    d.text((80, H - 40), "PhishScope", font=font(FONT_BOLD, 20), fill=INK)
    return img


def screenshot_slide(path, caption):
    shot = Image.open(path).convert("RGB")
    # fit inside the frame with a paper border
    shot.thumbnail((W - 120, H - 150), Image.LANCZOS)
    img = Image.new("RGB", (W, H), PAPER)
    x = (W - shot.width) // 2
    y = 70
    img.paste(shot, (x, y))
    d = ImageDraw.Draw(img)
    d.rectangle([x - 1, y - 1, x + shot.width, y + shot.height], outline=LINE)
    d.text((80, H - 58), caption, font=font(FONT, 24), fill=INK)
    return img


def terminal_slide(text):
    img = Image.new("RGB", (W, H), PAPER)
    d = ImageDraw.Draw(img)
    box = [70, 90, W - 70, H - 90]
    d.rectangle(box, fill=(20, 36, 61), outline=(11, 21, 36))
    mono = font(FONT_MONO, 17)
    y = 120
    for line in text.splitlines():
        d.text((100, y), line[:104], font=mono, fill=(230, 235, 242))
        y += 25
        if y > H - 120:
            break
    return img


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    metrics = json.load(open("eval/results/metrics.json"))["test_pooled"]
    slides = [
        (caption_slide("PhishScope", [
            "Phishing email triage with an explained verdict.",
            "SPF / DKIM / DMARC, link and attachment IOCs, 0-100 score, analyst action.",
            "Live console: samrudh2006.github.io/PhishScope",
        ], accent=INK), 8),
        (caption_slide("The problem it solves", [
            "A gateway says 'blocked'. An analyst still has to answer:",
            "which header check failed, which link is a lookalike, which file carries a macro.",
            "PhishScope answers that in one pass, and keeps the answer with the incident.",
        ], accent=INK), 10),
        (screenshot_slide(os.path.join(IMG, "console-queue.png"),
                          "Incident queue: score, verdict stamp, header inspector, evidence with contributions."), 14),
        (screenshot_slide(os.path.join(IMG, "console-live.png"),
                          "Live scan: the same engine runs in the browser through Pyodide. Nothing is uploaded."), 14),
        (screenshot_slide(os.path.join(IMG, "console-ticket.png"),
                          "Analyst actions: false positive with a reason, assign, close, export a Markdown ticket."), 12),
        (screenshot_slide(os.path.join(IMG, "console-mobile.png"),
                          "The same console at 390 px."), 8),
        (caption_slide("Measured, not claimed", [
            f"Test split: {metrics['n']:,} real messages, campaign-grouped split.",
            f"Precision {metrics['precision']:.3f}   Recall {metrics['recall']:.3f}   F1 {metrics['f1']:.3f}   ROC AUC {metrics['roc_auc']:.3f}",
            f"Ham false positives {metrics['ham_false_positive_rate']*100:.2f}% at the malicious line.",
            "Cross-corpus F1 0.437 and 0.166 - the honest limit, published next to the pooled number.",
        ], accent=RED), 14),
        (caption_slide("What it does not do", [
            "No link fetching, no attachment detonation, no cryptographic DKIM verification.",
            "It is a triage layer, not a mail gateway.",
            "A text baseline beats it on this corpus; the README says so and explains why.",
        ], accent=RED), 12),
        (terminal_slide("$ phishscope scan suspicious.eml\n\n"
                        "PhishScope triage  100/100  [############################]  MALICIOUS\n"
                        "from        : Dr. Benjamin Carter <cobiefule@stepcharter.org>\n"
                        "reply-to    : reply@2ndal7.com\n"
                        "subject     : Military Doctors Hid THIS Nerve Protocol\n\n"
                        "Authentication\n"
                        "  SPF   : fail\n"
                        "  DKIM  : none\n"
                        "  DMARC : fail\n\n"
                        "Evidence\n"
                        "  +8.42  [url] riskiest link 200.91.218.179: plain http:// link\n"
                        "  +5.83  [content] asks the reader to verify account credentials\n"
                        "  +1.32  [content] urgency pressure\n\n"
                        "Verdict: MALICIOUS - Quarantine and report to the security team"), 12),
        (caption_slide("Open source, measured, reproducible", [
            "github.com/Samrudh2006/PhishScope",
            "MIT licence. 46 tests including a per-signal suite and a precision gate in CI.",
            "Weights fitted on the dev split only, frozen, and committed with the fit script.",
        ], accent=INK), 10),
    ]

    frames = []
    for index, (image, seconds) in enumerate(slides):
        path = os.path.join(OUT, f"slide-{index:02d}.png")
        image.save(path)
        frames.append((path, seconds))

    list_path = os.path.join(OUT, "list.txt")
    with open(list_path, "w", encoding="utf-8") as fh:
        for path, seconds in frames:
            fh.write(f"file '{path}'\n")
            fh.write(f"duration {seconds}\n")
        fh.write(f"file '{frames[-1][0]}'\n")

    out = "docs/walkthrough.mp4"
    subprocess.run([
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "concat", "-safe", "0", "-i", list_path,
        "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-crf", "20",
        "-movflags", "+faststart", out,
    ], check=True)
    duration = sum(seconds for _path, seconds in frames)
    print(f"wrote {out} ({duration}s, {len(frames)} slides)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
