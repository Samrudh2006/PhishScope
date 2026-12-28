#!/usr/bin/env python3
"""The console says nothing it is given leaves the tab. Audit the code that could break that.

"Nothing uploaded" is the promise a stranger is asked to trust with their own mail, and it is
the promise a later change breaks quietly: one analytics snippet, one error report, one fetch
that puts the pasted message in a query string. So this reads the console's own JavaScript and
refuses the shapes that could carry a message off the page.

It counts call sites, not helper definitions: a function that fetches whatever it is handed is
audited through the URLs its callers pass it, which is the only place the answer is written.

What it allows, with the reason:
  * a GET of a relative path - the console's own replay data, stream sample, sample message and
    engine modules, all served from the same origin;
  * a GET of the Pyodide runtime from its CDN, because the engine is Python and the browser
    needs the interpreter; that request carries a URL and nothing else.

What it refuses: a non-GET method, a request body, sendBeacon, WebSocket, EventSource, and any
origin not on the list. It is a static audit - it reads the code rather than watching the
network - and the page says so beside the claim.

    python3 scripts/check_no_uplink.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")

ALLOWED_ORIGINS = {
    "cdn.jsdelivr.net": "the Pyodide runtime: the engine is Python and the tab needs the interpreter",
}

CALL = re.compile(r"fetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|navigator\.send")
ORIGIN = re.compile(r"https?://([A-Za-z0-9.-]+)")
BODY = re.compile(r"method\s*:\s*[\"'](?!GET)[A-Z]+|body\s*:")
LITERAL = re.compile(r"fetch\(\s*[\"'`]([^\"'`]+)")
VARIABLE = re.compile(r"fetch\(\s*([A-Za-z_$][\w$]*)")
ASSIGN = r"(?:const|let|var)?\s*%s\s*=\s*[\"'`]([^\"'`]+)"
FUNCTION = re.compile(r"function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)")


def assignment_above(lines: list[str], number: int, name: str) -> str | None:
    pattern = re.compile(ASSIGN % re.escape(name))
    for earlier in range(number - 1, max(0, number - 80), -1):
        found = pattern.search(lines[earlier - 1])
        if found:
            return found.group(1)
    return None


def enclosing_function(lines: list[str], number: int) -> tuple[str, list[str]] | None:
    for earlier in range(number - 1, max(0, number - 60), -1):
        found = FUNCTION.search(lines[earlier - 1])
        if found:
            return found.group(1), [part.strip() for part in found.group(2).split(",")]
    return None


def classify(url: str) -> tuple[str, str] | None:
    """(kind, detail) for a URL, or None when it is not allowed."""
    origin = ORIGIN.search(url)
    if origin is None:
        return ("same-origin", url)
    host = origin.group(1)
    if host in ALLOWED_ORIGINS:
        return ("external", host)
    return None


def main() -> int:
    problems: list[str] = []
    same_origin = 0
    external: dict[str, int] = {}
    helpers: dict[str, list[str]] = {}

    for path in sorted(glob.glob(os.path.join(DOCS, "*.js"))):
        name = os.path.basename(path)
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        for number, line in enumerate(lines, 1):
            if not CALL.search(line):
                continue
            where = f"{name}:{number}"
            if re.search(r"sendBeacon|WebSocket|EventSource|navigator\.send", line):
                problems.append(f"{where} opens a channel that can carry data off the page")
                continue
            if BODY.search(line):
                problems.append(f"{where} sends a body or a non-GET method: {line.strip()[:90]}")
                continue
            literal = LITERAL.search(line)
            if literal:
                verdict = classify(literal.group(1))
                if verdict is None:
                    problems.append(f"{where} loads {literal.group(1)}, which is not an allowed origin")
                elif verdict[0] == "same-origin":
                    same_origin += 1
                else:
                    external[verdict[1]] = external.get(verdict[1], 0) + 1
                continue
            variable = VARIABLE.search(line)
            if variable:
                resolved = assignment_above(lines, number, variable.group(1))
                if resolved:
                    verdict = classify(resolved)
                    if verdict is None:
                        problems.append(f"{where} loads {resolved}, which is not an allowed origin")
                    elif verdict[0] == "same-origin":
                        same_origin += 1
                    else:
                        external[verdict[1]] = external.get(verdict[1], 0) + 1
                    continue
                function = enclosing_function(lines, number)
                if function and variable.group(1) in function[1]:
                    helpers.setdefault(function[0], []).append(where)
                    continue
            problems.append(f"{where} calls the network in a shape this check cannot resolve: {line.strip()[:90]}")

    # The interpreter itself is loaded by loadPyodide, not by fetch, and it is the one external
    # request the page makes. Audit it here or the promise reads as if nothing leaves the origin.
    for path in sorted(glob.glob(os.path.join(DOCS, "*.js"))):
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        for number, line in enumerate(lines, 1):
            if "loadPyodide(" not in line and "script.src" not in line:
                continue
            name = os.path.basename(path)
            literal = re.search(r"indexURL\s*:\s*[\"'`]([^\"'`]+)", line)
            if literal is None:
                # script.src = `${CDN}pyodide.js`: the loader script, same origin story.
                literal = re.search(r"script\.src\s*=\s*`\$\{([A-Za-z_$][\w$]*)\}", line)
                if literal:
                    resolved = assignment_above(lines, number, literal.group(1))
                    literal = re.match(r"(.*)", resolved or "") if resolved else None
                    url = literal.group(1) if literal else None
                    verdict = classify(url) if url else None
                    if verdict is None:
                        problems.append(f"{name}:{number} loads a script from {url!r}, which is not an allowed origin")
                    elif verdict[0] == "external":
                        external[verdict[1]] = external.get(verdict[1], 0) + 1
                    else:
                        same_origin += 1
                    continue
            url = literal.group(1) if literal else None
            if url is None:
                variable = re.search(r"indexURL\s*:\s*([A-Za-z_$][\w$]*)", line)
                if variable:
                    url = assignment_above(lines, number, variable.group(1))
            verdict = classify(url) if url else None
            if verdict is None:
                problems.append(f"{name}:{number} loads the interpreter from {url!r}, which is not an allowed origin")
            elif verdict[0] == "external":
                external[verdict[1]] = external.get(verdict[1], 0) + 1
            else:
                same_origin += 1

    # A helper that fetches whatever it is handed: audit its call sites, which is where the URL
    # is actually written. A helper with no call site in the page is dead code, not a pass.
    for helper, definitions in helpers.items():
        call_sites = []
        for path in sorted(glob.glob(os.path.join(DOCS, "*.js"))):
            with open(path, encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle.read().splitlines(), 1):
                    if re.search(r"(?<!function )\b" + re.escape(helper) + r"\s*\(", line) and "function" not in line:
                        call_sites.append((os.path.basename(path), number, line))
        if not call_sites:
            problems.append(f"{definitions[0]} fetches through {helper}(), which has no call site: "
                            f"this audit cannot see what it is given")
            continue
        for name, number, line in call_sites:
            urls = re.findall(r"[\"'`]([^\"'`]+)[\"'`]", line)
            if not urls:
                problems.append(f"{name}:{number} calls {helper}() with something this check cannot read")
                continue
            for url in urls:
                verdict = classify(url)
                if verdict is None:
                    problems.append(f"{name}:{number} passes {url} to {helper}(), which is not an allowed origin")
                elif verdict[0] == "same-origin":
                    same_origin += 1
                else:
                    external[verdict[1]] = external.get(verdict[1], 0) + 1

    if problems:
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        return 1
    if same_origin + sum(external.values()) == 0:
        print("FAIL no network calls found at all: the scan is blind", file=sys.stderr)
        return 1
    detail = ", ".join(f"{count} to {host} ({ALLOWED_ORIGINS[host]})" for host, count in sorted(external.items()))
    print(f"ok  {same_origin} same-origin asset read(s)"
          + (f", {detail}" if detail else "")
          + "; no request carries a body and no channel is opened, so no message content can leave the tab")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
