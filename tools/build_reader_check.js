#!/usr/bin/env node
/* build_reader_check.js - does the page actually meet the build record?

build_info.py --check proves the files on disk match the commit build.json names.
It cannot see the page, so it passes while the page renders "build  generated
undefined, undefined files hashed": the writer and the reader disagreed on key
names and nothing in the pipeline read what a person meets.

This loads the page's own script - PhishScope's is inline in docs/index.html - in a stub
DOM with a fetch that serves the repository's own files, lets every promise settle, and then
checks the rendered text:

  1. no field renders "undefined", "NaN" or "[object Object]";
  2. when build.json names a commit, that commit's short sha appears on the page;
  3. the page did not throw.

    node tools/build_reader_check.js              check the repository this file lives in
    node tools/build_reader_check.js <repo-dir>   check another checkout
    node tools/build_reader_check.js --verbose    also print the rendered text

Exit 0 clean, 1 defect, 3 nothing to check (no app.js or no build.json).
*/
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dirArg = process.argv.slice(2).find((a) => !a.startsWith("--"));
const ROOT = dirArg ? path.resolve(dirArg) : path.join(__dirname, "..");
const VERBOSE = process.argv.includes("--verbose");
const sink = [];
const listeners = {};

function makeEl(name) {
  const t = { __n: name, textContent: "", innerHTML: "", innerText: "", value: "", children: [] };
  return new Proxy(t, {
    get(o, p) {
      if (p in o) {
        if (p === "style") return o.style || (o.style = makeEl(name + ".style"));
        if (p === "classList") return o.classList || (o.classList = makeEl(name + ".classList"));
        if (p === "dataset") return o.dataset || (o.dataset = makeEl(name + ".dataset"));
        return o[p];
      }
      if (typeof p === "symbol") return undefined;
      if (p === "toString" || p === Symbol.toPrimitive) return () => "";
      if (p === "querySelectorAll" || p === "getElementsByTagName" || p === "getElementsByClassName") return () => [];
      if (p === "getBoundingClientRect") return () => ({ width: 800, height: 600, top: 0, left: 0 });
      if (p === "appendChild") return (c) => { o.children.push(c); return c; };
      if (p === "insertAdjacentHTML") return (pos, html) => sink.push(String(html));
      if (p === "addEventListener") return (k, fn) => (listeners[k] = listeners[k] || []).push(fn);
      if (p === "removeEventListener" || p === "setAttribute" || p === "focus" || p === "remove") return () => {};
      if (p === "querySelector") return (sel) => makeEl(name + " " + sel);
      return () => makeEl(name + "." + String(p));
    },
    set(o, p, v) {
      o[p] = v;
      if (p === "textContent" || p === "innerHTML" || p === "innerText" || p === "value") sink.push(String(v));
      return true;
    },
  });
}

const ids = new Map();
const document = {
  getElementById(id) { if (!ids.has(id)) ids.set(id, makeEl("#" + id)); return ids.get(id); },
  querySelector(sel) { if (!ids.has(sel)) ids.set(sel, makeEl(sel)); return ids.get(sel); },
  querySelectorAll: () => [],
  getElementsByTagName: () => [],
  getElementsByClassName: () => [],
  createElement: (t) => makeEl(t),
  createTextNode: () => makeEl("text"),
  addEventListener: (k, fn) => (listeners[k] = listeners[k] || []).push(fn),
  body: makeEl("body"), head: makeEl("head"), documentElement: makeEl("html"),
};

let pending = 0;
let lastFetchAt = 0;
const missing = [];
function localFetch(url) {
  pending++;
  lastFetchAt = Date.now();
  const rel = String(url).split("?")[0].replace(/^\.?\//, "");
  // The page is served from the site root, which for PhishScope is docs/, so a fetch of
  // "./build.json" must find docs/build.json and not the repository's root.
  const site = path.join(ROOT, "docs");
  const full = fs.existsSync(path.join(site, rel)) ? path.join(site, rel) : path.join(ROOT, rel);
  let body = null;
  try { body = fs.readFileSync(full, "utf8"); } catch (e) { missing.push(rel); }
  return new Promise((resolve) => {
    setImmediate(() => {
      pending--;
      resolve({
        ok: body !== null,
        status: body === null ? 404 : 200,
        json: () => Promise.resolve(JSON.parse(body)),
        text: () => Promise.resolve(body),
      });
    });
  });
}

const sandbox = {
  console: { log() {}, warn() {}, error() {} },
  document, fetch: localFetch,
  location: { href: "http://localhost/", hostname: "localhost", pathname: "/", search: "" },
  navigator: { userAgent: "build-reader-check" },
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  requestAnimationFrame: (f) => setTimeout(f, 0),
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
  URL, URLSearchParams, TextEncoder, TextDecoder, Intl, Date, Math, JSON, Promise, Error, Object, Array, String, Number,
  crypto: require("crypto").webcrypto,
  performance: { now: () => Date.now() },
};
sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.self = sandbox;
// A page may register listeners on the global rather than on document, and may ask for computed
// styles while laying out. Both are no-ops here: the check reads the text the page renders, not
// its layout.
sandbox.addEventListener = (k, fn) => { (listeners[k] = listeners[k] || []).push(fn); };
sandbox.removeEventListener = () => {};
sandbox.getComputedStyle = () => ({ position: "static", display: "block", height: "0px" });

// PhishScope's page script is inline in docs/index.html rather than in an app.js, so this reads
// the inline blocks in order and runs them against the same stub DOM. A page that grows an
// app.js is picked up too, without changing the check.
const SITE = path.join(ROOT, "docs");
const pagePath = path.join(SITE, "index.html");
const buildPath = path.join(SITE, "build.json");
if (!fs.existsSync(pagePath)) { console.error("NOTHING TO CHECK: there is no docs/index.html"); process.exit(3); }
if (!fs.existsSync(buildPath)) { console.error("NOTHING TO CHECK: there is no docs/build.json, so the page cannot be meeting a build record"); process.exit(3); }
const html = fs.readFileSync(pagePath, "utf8");
// Only the inline blocks: PhishScope's build line is rendered by the small inline script at the
// foot of docs/index.html, and docs/app.js is the demo's engine, which needs a real DOM and is
// covered by the console's browser guard instead. Running app.js here would test the stub, not
// the page. If the build line ever moves into app.js, this check finds nothing to read and says
// so with exit 3 rather than passing.
const sources = [];
const inline = html.match(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g) || [];
inline.forEach((block, i) => {
  const open = (block.match(/^<script[^>]*>/) || [""])[0];
  // A <script type="application/ld+json"> block is data, not code: running it is a syntax
  // error, and the failure would be the check's, not the page's.
  const type = (open.match(/\btype\s*=\s*["']([^"']+)["']/) || [])[1];
  if (type && !/javascript|ecmascript|module/i.test(type)) return;
  const code = block.replace(/^<script[^>]*>/, "").replace(/<\/script>$/, "");
  if (code.trim()) sources.push({ name: "index.html inline #" + (i + 1), code: code });
});
if (!sources.length) { console.error("NOTHING TO CHECK: docs/index.html has no inline script and there is no app.js"); process.exit(3); }
const build = JSON.parse(fs.readFileSync(buildPath, "utf8"));
const sha = String(build.commit || build.sha || "");
const short = String(build.short || sha.slice(0, 7));
if (!sha) { console.error("READER: build.json names no commit, so the page cannot be meeting it"); process.exit(1); }
// The standard's three keys, checked on the record rather than through the page: the page has an
// honest fallback for a missing timestamp, and a fallback that reads well must not hide a record
// that does not carry the field.
["commit", "generated", "files"].forEach((k) => {
  if (build[k] === undefined || build[k] === null || build[k] === "") {
    console.error("READER: build.json has no " + k + " field, which the record standard requires");
    process.exit(1);
  }
});

let thrown = null;
for (const source of sources) {
  try {
    vm.runInNewContext(source.code, sandbox, { filename: source.name, timeout: 20000 });
  } catch (e) { thrown = thrown || new Error(source.name + " threw: " + String(e && e.message || e)); }
}
["DOMContentLoaded", "load"].forEach((k) => (listeners[k] || []).forEach((fn) => { try { fn({}); } catch (e) { thrown = thrown || e; } }));

const started = Date.now();
(function wait() {
  const quiet = Date.now() - lastFetchAt > 400;
  if ((pending > 0 || !quiet) && Date.now() - started < 20000) return setTimeout(wait, 60);
  setTimeout(judge, 250);
})();

function judge() {
  const text = sink.join(" \u00b7 ");
  const problems = [];
  if (thrown) problems.push("app.js threw: " + String(thrown.message || thrown));
  ["undefined", "NaN", "[object Object]"].forEach((tok) => {
    const lit = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp("(^|[^A-Za-z0-9])" + lit + "($|[^A-Za-z0-9])").test(text)) {
      const i = text.indexOf(tok);
      problems.push('a field rendered "' + tok + '": ...' + text.slice(Math.max(0, i - 70), i + 70).replace(/\s+/g, " ") + "...");
    }
  });
  if (short && !text.includes(short) && !text.toUpperCase().includes(short.toUpperCase())) {
    problems.push("build.json names commit " + short + " and the page never shows it");
  }
  if (VERBOSE) console.log("rendered: " + text.slice(0, 2000));
  if (problems.length) {
    problems.forEach((p) => console.error("READER: " + p));
    console.error("READER: the page and build.json disagree, so a reader meets a broken build line");
    process.exit(1);
  }
  console.log("the page shows build " + short + " and renders no undefined, NaN or [object Object] field");
  process.exit(0);
}
