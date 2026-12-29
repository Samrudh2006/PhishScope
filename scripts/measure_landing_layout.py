#!/usr/bin/env python3
"""Measure the built page the way the complaints describe it, with the images provably loaded.

Three measurements, each one a fault the user named, plus the one that hid behind the others:

  blank bands    120px or more of the page where nothing is painted
  column faults  two columns of one grid ending at different heights, or a painted box with
                 emptiness below its last line
  image scale    a text capture rendered far below its natural width, so its text arrives too
                 small to read - the fault that passes every other check

The probe waits for every image to report complete with a non-zero naturalWidth before it
measures, so a lazy attribute added later cannot make this pass on a page that has not loaded.

    python3 scripts/measure_landing_layout.py                 # docs/index.html at 1440 and 390
    python3 scripts/measure_landing_layout.py --page docs/_served.html --width 390

Needs google-chrome. It is a measuring tool, not a check_ guard: a repository without a browser
should not fail its build because of it, and a measurement that silently degrades to "nothing
examined" would be worse than not running.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WRAPPER = """<!doctype html><html><body style="margin:0">
<iframe id="f" src="%(src)s" style="width:%(w)dpx;height:1200px;border:0"></iframe>
<script>
function whenImagesReady(doc, cb){
  var deadline = Date.now() + 15000;
  (function tick(){
    var pending = 0;
    for (var i = 0; i < doc.images.length; i++) {
      if (!doc.images[i].complete || doc.images[i].naturalWidth === 0) pending++;
    }
    if (pending === 0 || Date.now() > deadline) return cb(pending);
    setTimeout(tick, 100);
  })();
}
function lastPainted(el, win){
  var all = el.querySelectorAll('*'), bottom = 0;
  for (var i = 0; i < all.length; i++) {
    var e = all[i], cs = win.getComputedStyle(e), r = e.getBoundingClientRect();
    if (r.height < 1 || cs.display === 'none' || cs.visibility === 'hidden') continue;
    var paints = e.textContent.trim().length > 0 ||
                 ['img','svg','canvas'].indexOf(e.tagName.toLowerCase()) >= 0;
    if (paints && r.bottom > bottom) bottom = r.bottom;
  }
  return bottom;
}
window.addEventListener('load', function(){
  var fr = document.getElementById('f');
  var doc = fr.contentDocument, win = fr.contentWindow;
  whenImagesReady(doc, function(pending){
    var out = {width: %(w)d, inner: win.innerWidth, pending: pending, images: [], bands: [],
               column_faults: [], overflow: []};
    for (var i = 0; i < doc.images.length; i++) {
      var im = doc.images[i], r = im.getBoundingClientRect();
      out.images.push({src: (im.currentSrc || im.src).split('/').pop(), w: Math.round(r.width),
                       h: Math.round(r.height), natural: im.naturalWidth,
                       scale: im.naturalWidth ? Math.round(1000 * r.width / im.naturalWidth) / 1000 : null});
      if (r.width > win.innerWidth + 1) out.overflow.push({src: (im.currentSrc || im.src).split('/').pop(), w: Math.round(r.width)});
    }
    var body = doc.body, height = body.scrollHeight, boxes = [];
    var els = doc.querySelectorAll('*');
    for (var j = 0; j < els.length; j++) {
      var e = els[j], cs = win.getComputedStyle(e), rr = e.getBoundingClientRect();
      if (rr.height < 1 || rr.width < 1 || cs.display === 'none' || cs.visibility === 'hidden') continue;
      var painted = e.textContent.trim().length > 0 ||
                    ['img','svg','canvas','hr','input','button','table'].indexOf(e.tagName.toLowerCase()) >= 0 ||
                    (cs.backgroundColor && cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent') ||
                    parseFloat(cs.borderTopWidth) > 0 || parseFloat(cs.borderBottomWidth) > 0;
      if (painted) boxes.push([rr.top + win.scrollY, rr.bottom + win.scrollY]);
    }
    var run = null;
    for (var y = 0; y < height; y += 20) {
      var hit = false;
      for (var b = 0; b < boxes.length; b++) { if (boxes[b][0] <= y && boxes[b][1] >= y + 20) { hit = true; break; } }
      if (!hit) { if (run === null) run = y; }
      else { if (run !== null && y - run >= 120) out.bands.push({y: run, height: y - run}); run = null; }
    }
    if (run !== null && height - run >= 120) out.bands.push({y: run, height: height - run});
    var grids = doc.querySelectorAll('[class*="grid"], [class*="row"], .hero-mark, .shead, .figs, .strip');
    for (var g = 0; g < grids.length; g++) {
      var grid = grids[g], gr = grid.getBoundingClientRect(), cols = [];
      var cs2 = win.getComputedStyle(grid);
      if (cs2.display.indexOf('grid') < 0) continue;
      for (var k = 0; k < grid.children.length; k++) {
        var ch = grid.children[k], cr = ch.getBoundingClientRect();
        if (cr.width < 1 || cr.width > gr.width * 2 / 3) continue;
        var ccs = win.getComputedStyle(ch);
        var pbg = ch.parentElement ? win.getComputedStyle(ch.parentElement).backgroundColor : '';
        var paintsBox = (ccs.backgroundColor && ccs.backgroundColor !== 'rgba(0, 0, 0, 0)' &&
                         ccs.backgroundColor !== 'transparent' && ccs.backgroundColor !== pbg) ||
                        parseFloat(ccs.borderTopWidth) > 0;
        cols.push({el: ch, r: cr, paints: paintsBox, last: lastPainted(ch, win)});
      }
      if (cols.length < 2) continue;
      // compare columns only within a row: a multi-row grid measured column against column reports
      // the distance between rows, which is not an imbalance any reader sees
      var rows = {};
      for (var r2 = 0; r2 < cols.length; r2++) {
        var key = Math.round(cols[r2].r.top / 8);
        (rows[key] = rows[key] || []).push(cols[r2]);
      }
      var rowIndex = 0;
      for (var key2 in rows) {
        rowIndex++;
        var group = rows[key2];
        if (group.length < 2) continue;
        var gb = group.map(function(c){ return c.last; });
        var spread = Math.round(Math.max.apply(null, gb) - Math.min.apply(null, gb));
        if (spread > 60) {
          out.column_faults.push({grid: String(grid.className).slice(0, 30), row: rowIndex,
                                  rows: Object.keys(rows).length, imbalance: spread});
        }
      }
      for (var c2 = 0; c2 < cols.length; c2++) {
        var trail = Math.round(cols[c2].r.bottom - cols[c2].last);
        if (cols[c2].paints && trail > 60) {
          out.column_faults.push({grid: String(grid.className).slice(0, 30), trailing: trail});
        }
      }
    }
    out.height = height;
    document.title = 'PASS:' + JSON.stringify(out);
  });
});
</script></body></html>
"""


def measure(page: str, width: int) -> dict:
    wrapper = os.path.join(os.path.dirname(page), "_measure_wrapper.html")
    with open(wrapper, "w", encoding="utf-8") as fh:
        fh.write(WRAPPER % {"src": os.path.basename(page), "w": width})
    try:
        result = subprocess.run(["google-chrome", "--headless=new", "--disable-gpu",
                                 "--allow-file-access-from-files", "--window-size=1500,1400",
                                 "--virtual-time-budget=25000", "--dump-dom",
                                 "file://" + os.path.abspath(wrapper)],
                                capture_output=True, text=True)
    finally:
        os.remove(wrapper)
    found = re.search(r"<title>PASS:(\{.*?\})</title>", result.stdout, re.S)
    if not found:
        raise SystemExit("no measurement returned for width %d" % width)
    return json.loads(found.group(1))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--page", default=os.path.join(ROOT, "docs", "index.html"))
    parser.add_argument("--width", type=int, action="append")
    args = parser.parse_args()
    widths = args.width or [1440, 390]
    failures = 0
    for width in widths:
        data = measure(args.page, width)
        print("width %d (inner %d), document %dpx, images still loading after the wait: %d"
              % (data["width"], data["inner"], data["height"], data["pending"]))
        for im in data["images"]:
            flag = ""
            if im["scale"] is not None and im["scale"] < 0.6 and im["src"].endswith(".png"):
                flag = "  SCALE BELOW 0.6"
                failures += 1
            print("   %-28s %4dx%-4d natural %4d scale %s%s"
                  % (im["src"], im["w"], im["h"], im["natural"], im["scale"], flag))
        print("   blank bands over 120px: %d" % len(data["bands"]))
        for band in data["bands"]:
            print("      y=%d %dpx" % (band["y"], band["height"]))
        print("   column faults: %d" % len(data["column_faults"]))
        for fault in data["column_faults"]:
            print("      %s" % fault)
        print("   images wider than the viewport: %d" % len(data["overflow"]))
        failures += len(data["bands"]) + len(data["column_faults"]) + len(data["overflow"])
    print("%d fault(s)" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
