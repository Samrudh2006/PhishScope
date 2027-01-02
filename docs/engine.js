/* Live scan: runs the real PhishScope engine in this tab via Pyodide.
   Nothing is uploaded; the message never leaves the browser. */
(() => {
  "use strict";

  const CDN = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
  // Every module the engine imports has to be listed here, because this list is what gets
  // written into the browser's filesystem. "params" was missing and the console booted to
  // "engine: failed to load" for every visitor, while the precomputed queue rendered normally
  // and hid it. scripts/check_engine_modules.py now compares this list with the imports.
  // The list is what gets written into the browser's filesystem, so it has to be exactly the set
  // the engine can reach - no more, no less. Two entries were dead weight: "report" and "redact"
  // are imported by the command-line tool, never by the analyser or the link scorer, so they were
  // fetched and written on every visit for nothing. dnsq stays for the opposite reason: auth.py
  // imports it inside a function, so it never shows up in a module-level scan of imports and a
  // reader would call it unused - remove it and the SPF/DKIM path raises on the messages that
  // need it. tests/test_console_mounts.py compares this list with the import closure both ways.
  const MODULES = ["__init__", "analyzer", "auth", "content", "eml", "htmlscan",
    "intel", "urls", "attachments", "scoring", "dnsq", "campaign", "dom",
    "params"];

  const dot = document.getElementById("engineDot");
  const label = document.getElementById("engineLabel");

  const engine = {
    pyodide: null,
    loading: null,
    ready: false,
  };

  function setStatus(kind, text) {
    dot.className = `dot ${kind}`;
    label.textContent = text;
  }

  async function fetchText(url) {
    const res = await fetch(url, { cache: "force-cache" });
    if (!res.ok) throw new Error(`${url} -> ${res.status}`);
    return res.text();
  }

  async function init() {
    if (engine.ready) return engine.pyodide;
    if (engine.loading) return engine.loading;

    engine.loading = (async () => {
      setStatus("loading", "engine: loading python runtime");
      if (!window.loadPyodide) {
        await new Promise((resolve, reject) => {
          const script = document.createElement("script");
          script.src = `${CDN}pyodide.js`;
          script.onload = resolve;
          script.onerror = () => reject(new Error("pyodide download failed"));
          document.head.appendChild(script);
        });
      }
      const pyodide = await window.loadPyodide({ indexURL: CDN });
      setStatus("loading", "engine: mounting phishscope");

      await pyodide.runPythonAsync("import os\nos.makedirs('/phishscope', exist_ok=True)");
      // These fetches were a loop of awaits, so thirteen module files arrived one round trip
      // after another: measured on the live site, the first started at 2,885 ms and the last
      // finished at 12,774 ms - 9.9 seconds of the boot spent waiting on a queue of small files.
      // They are independent, so they go together and the write happens once they are all here.
      const sources = await Promise.all(
        MODULES.map((name) => fetchText(`./engine/${name}.py`)));
      MODULES.forEach((name, index) => {
        pyodide.FS.writeFile(`/phishscope/${name}.py`, sources[index]);
      });
      try {
        const weights = await fetchText("./engine/weights.json");
        pyodide.FS.writeFile("/phishscope/weights.json", weights);
      } catch (err) {
        console.warn("weights.json missing, engine falls back to hand weights", err);
      }

      await pyodide.runPythonAsync(`
import json, sys
sys.path.insert(0, "/")
from phishscope.analyzer import analyze_bytes, __version__ as engine_version

def _phishscope_analyze(text):
    return json.dumps(analyze_bytes(text.encode("utf-8", "replace")).to_dict(), default=str)

def _phishscope_version():
    return engine_version

from phishscope.urls import URLRecord, analyze_url

def _phishscope_url(text):
    """Score one URL the same way the message scanner scores a link in a message."""
    return json.dumps(analyze_url(URLRecord(raw=text.strip(), source="manual")).to_dict(), default=str)
`);
      engine.pyodide = pyodide;
      engine.ready = true;
      const version = pyodide.runPython("_phishscope_version()");
      setStatus("ready", `engine: ready (v${version})`);
      const chip = document.getElementById("appVersion");
      if (chip) chip.textContent = `v${version}`;
      return pyodide;
    })().catch((err) => {
      setStatus("error", "engine: failed to load");
      throw err;
    });

    return engine.loading;
  }

  async function scoreUrl(text) {
    const pyodide = await init();
    const fn = pyodide.globals.get("_phishscope_url");
    const payload = fn(text);
    fn.destroy();
    return JSON.parse(payload);
  }

  async function analyze(text) {
    const pyodide = await init();
    const fn = pyodide.globals.get("_phishscope_analyze");
    const payload = fn(text);
    fn.destroy();
    return JSON.parse(payload);
  }

  // ---------------------------------------------------------------- ui
  const drop = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  const rawInput = document.getElementById("rawInput");
  const statusEl = document.getElementById("scanStatus");
  const resultEl = document.getElementById("scanResult");

  async function runAnalysis(text, name) {
    if (!text || !text.trim()) {
      statusEl.textContent = "Paste a message or choose a file first.";
      return;
    }
    statusEl.textContent = "analysing...";
    resultEl.hidden = true;
    try {
      const started = performance.now();
      const analysis = await analyze(text);
      const elapsed = Math.round(performance.now() - started);
      statusEl.textContent = `analysed ${name || "message"} in ${elapsed} ms`;
      renderResult(analysis, name);
      window.PhishScope.addIncident(analysis, "live", name);
      window.PhishScope.toast(`Your message: ${analysis.verdict} (${analysis.score}/100). The sample queue is set aside.`);
    } catch (err) {
      console.error(err);
      statusEl.textContent = `analysis failed: ${err.message}`;
      setStatus("error", "engine: error");
    }
  }

  function renderResult(analysis, name) {
    const email = analysis.email || {};
    const auth = analysis.authentication || {};
    const findings = (analysis.findings || []).slice(0, 6);
    resultEl.hidden = false;
    resultEl.innerHTML = `
      <div class="ownline"><strong>Your result, from the message you supplied</strong>
        <span>${window.PhishScope.esc(name || "pasted message")} &middot; analysed in this tab &middot; nothing uploaded &middot; not a precomputed row</span></div>
      <div class="verdict-row">
        <span class="big-score">${analysis.score}</span>
        <span class="stamp ${analysis.verdict}">${analysis.verdict}</span>
        <span class="meta">${window.PhishScope.esc(name || "pasted message")}</span>
      </div>
      <div class="meta" style="margin-bottom:10px">
        ${window.PhishScope.esc(email.from_display || "")} &lt;${window.PhishScope.esc(email.from_address || "-")}&gt;
        &middot; ${window.PhishScope.esc(email.subject || "(no subject)")}
      </div>
      <div class="section">
        <h3>Authentication</h3>
        <div class="authrow"><span class="mech">SPF</span>${pill(auth.spf && auth.spf.result)}<span class="meta">${window.PhishScope.esc((auth.spf && auth.spf.domain) || "no identity")}</span></div>
        <div class="authrow"><span class="mech">DKIM</span>${pill((auth.dkim || []).some((d) => d.result === "pass") ? "pass" : ((auth.dkim || [])[0] || {}).result)}<span class="meta">${(auth.signatures || []).length} signature${(auth.signatures || []).length === 1 ? "" : "s"}</span></div>
        <div class="authrow"><span class="mech">DMARC</span>${pill(auth.dmarc && auth.dmarc.result)}<span class="meta">${window.PhishScope.esc((auth.dmarc && auth.dmarc.detail) || "")}</span></div>
      </div>
      <div class="section">
        <h3>Evidence</h3>
        ${findings.map((f) => `<div class="finding"><span class="w">${f.contribution >= 0 ? "+" : ""}${Number(f.contribution || 0).toFixed(2)}</span><span class="cat">${window.PhishScope.esc(f.category)}</span><span>${window.PhishScope.esc(f.note)}</span></div>`).join("") || '<div class="meta">No positive findings.</div>'}
      </div>
      <div class="meta">${window.PhishScope.esc(analysis.action)}</div>
    `;
  }

  function pill(result) {
    const value = (result || "none").toLowerCase();
    const cls = value === "pass" ? "pass" : (["fail", "softfail", "permerror"].includes(value) ? "fail" : "none");
    return `<span class="pill ${cls}">${window.PhishScope.esc(value)}</span>`;
  }

  async function loadSample() {
    const path = "./samples/huntington-bank-phish.eml";
    statusEl.textContent = "loading the sample message";
    try {
      const res = await fetch(path, { cache: "no-cache" });
      if (!res.ok) throw new Error(path + " -> " + res.status);
      const text = await res.text();
      rawInput.value = text;
      window.PhishScope.showView("live");
      await runAnalysis(text, "huntington-bank-phish.eml (sample)");
    } catch (err) {
      statusEl.textContent = "sample message not available: " + err.message;
    }
  }

  function bind() {
    const btnSample = document.getElementById("btnSample");
    if (btnSample) btnSample.addEventListener("click", loadSample);
    drop.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      const text = await file.text();
      rawInput.value = text.slice(0, 400000);
      runAnalysis(text, file.name);
    });
    ["dragenter", "dragover"].forEach((evt) => drop.addEventListener(evt, (event) => {
      event.preventDefault();
      drop.classList.add("hot");
    }));
    ["dragleave", "drop"].forEach((evt) => drop.addEventListener(evt, (event) => {
      event.preventDefault();
      drop.classList.remove("hot");
    }));
    drop.addEventListener("drop", async (event) => {
      const file = event.dataTransfer.files && event.dataTransfer.files[0];
      if (!file) return;
      const text = await file.text();
      rawInput.value = text.slice(0, 400000);
      runAnalysis(text, file.name);
    });
    document.getElementById("btnAnalyze").addEventListener("click", () => runAnalysis(rawInput.value, "pasted message"));
    const urlInput = document.getElementById("urlInput");
    const urlOut = document.getElementById("urlOut");
    async function checkUrl() {
      const value = (urlInput.value || "").trim();
      if (!value) { urlOut.className = "urlout"; urlOut.textContent = "Paste a URL first."; return; }
      urlOut.className = "urlout";
      urlOut.textContent = "scoring...";
      try {
        const started = performance.now();
        const result = await scoreUrl(value);
        const elapsed = Math.round(performance.now() - started);
        const flags = (result.flags || []).map((f) => `<code>${f}</code>`).join(" ");
        const flagged = result.score >= 10;
        urlOut.className = "urlout " + (flagged ? "bad" : "ok");
        urlOut.innerHTML = `<b>${result.score}</b> points - ${flagged
            ? "at or above the score-10 cutoff the product flags a link at"
            : "below the score-10 cutoff, so this link would not be flagged on its own"}
          &middot; host <code>${result.host || "-"}</code>
          &middot; ${flags || "no flags"}
          <span class="muted">(${elapsed} ms, in this tab)</span>`;
      } catch (err) {
        urlOut.className = "urlout bad";
        urlOut.textContent = "could not score that URL: " + err.message;
      }
    }
    const urlBtn = document.getElementById("urlBtn");
    if (urlBtn) {
      urlBtn.addEventListener("click", checkUrl);
      urlInput.addEventListener("keydown", (event) => { if (event.key === "Enter") checkUrl(); });
    }
    document.getElementById("btnClear").addEventListener("click", () => {
      rawInput.value = "";
      resultEl.hidden = true;
      statusEl.textContent = "";
    });
    // The runtime is 5.4 MB and a visitor who came to read the queue never needs it: that queue is
    // precomputed. This used to start it 1.2 s after load for everyone, which meant the plain
    // console page fetched 5,437 KB and ran a Python start for a page that needs neither. Now it
    // starts when something is about to use it, or when the tab is idle after the queue has
    // painted - in that order, so the queue's own fetches never compete with it.
    const warm = () => { init().catch(() => {}); };
    window.PhishScope = window.PhishScope || {};
    window.PhishScope.warmEngine = warm;
    // The press that needs the engine says so while it waits: a click that looks like nothing
    // happened for four seconds reads as broken, and that is worse than the four seconds.
    const analyzeBtn = document.getElementById("btnAnalyze");
    if (analyzeBtn) {
      const label = analyzeBtn.textContent;
      analyzeBtn.addEventListener("click", () => {
        if (engine.ready) return;
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = "starting engine...";
        init().catch(() => {}).finally(() => {
          analyzeBtn.disabled = false;
          analyzeBtn.textContent = label;
        });
      }, {capture: true});
    }
    const idle = window.requestIdleCallback || ((fn) => setTimeout(fn, 2000));
    // After the queue has actually painted, not merely when the thread first looks idle: an idle
    // callback fires during the network wait, and measured that way the runtime was back at
    // t=629 ms, in front of the queue's own fetches - which is the cost this change exists to
    // remove.
    const warmAfterQueue = () => {
      const body = document.getElementById("queueBody");
      if (body && body.children.length) { idle(() => warm(), {timeout: 5000}); return; }
      setTimeout(warmAfterQueue, 100);
    };
    setTimeout(warmAfterQueue, 300);
    // ?run=1 is the one-click path the landing page's Use now points at: load the bundled
    // sample and analyse it, so a stranger's first click produces a verdict rather than a
    // page that scrolls. ?sample is the older spelling of the same thing and still works.
    const params = new URLSearchParams(location.search);
    if (params.get("run") === "1" || params.has("sample")) setTimeout(loadSample, 200);
  }

  window.PhishScope = window.PhishScope || {};
  window.PhishScope.engine = engine;
  window.PhishScope.analyze = analyze;
  window.PhishScope.scoreUrl = scoreUrl;
  document.addEventListener("DOMContentLoaded", bind);
})();
