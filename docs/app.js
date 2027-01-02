/* PhishScope console: queue, incident detail, analyst actions.
   Standalone static app. No framework, no build step. */
(() => {
  "use strict";

  const STORE_KEY = "phishscope.state.v1";
  const state = {
    incidents: [],            // {id, analysis, received, source, origin}
    mineOnly: false,          // true once the visitor has analysed their own message
    statuses: {},             // id -> {status, assignee, reason, updated}
    selectedId: null,
    band: "all",
    status: "open",
    query: "",
    sensorFilter: "all",      // "all" or one sensor name from a loaded findings file
    streamRows: [],           // findings from `phishscope stream --jsonl`
    negativeReasons: {},      // code -> why that flag carries a negative weight
    scoreScale: null,         // the engine's bridge from contributions to the 0-100 score
  };

  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));
  const esc = (value) => String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  const fmtBytes = (n) => {
    if (!n && n !== 0) return "-";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  };

  const timeOf = (iso) => {
    const d = iso ? new Date(iso) : null;
    if (!d || Number.isNaN(d.getTime())) return "-";
    return d.toISOString().slice(11, 16) + "Z";
  };

  // ---------------------------------------------------------------- state
  function loadStore() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) state.statuses = JSON.parse(raw) || {};
    } catch (err) { state.statuses = {}; }
  }
  function saveStore() {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(state.statuses)); } catch (err) { /* private mode */ }
  }
  function statusOf(id) {
    return state.statuses[id] || { status: "open", assignee: "", reason: "", updated: "" };
  }
  function setStatus(id, patch) {
    state.statuses[id] = { ...statusOf(id), ...patch, updated: new Date().toISOString() };
    saveStore();
    renderAll();
  }

  // ---------------------------------------------------------------- data
  async function loadReplay() {
    try {
      const res = await fetch("./data/replay.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`replay.json ${res.status}`);
      const payload = await res.json();
      const items = (payload.items || []).map((item, index) => ({
        id: `replay-${index}`,
        analysis: item,
        received: item.received || null,
        origin: "replay",
        label: item.label || "",
      }));
      state.incidents = items.sort((a, b) => b.analysis.score - a.analysis.score);
      window.PhishScope.replay = { meta: payload, items };
      document.getElementById("countReplay").textContent = String(items.length);
    } catch (err) {
      console.warn("replay data unavailable", err);
    }
  }

  // A fitted model with correlated features puts negative weights on flags whose text sounds
  // incriminating, because a stronger signal already carries that evidence. The CLI and the
  // markdown report print the reason under the line; without it the console shows "-5.28
  // 1 high-risk link(s)" under a malicious verdict and reads as the tool arguing with itself.
  // The strings live in phishscope/report.py, and scripts/build_negative_reasons.py renders them
  // into data/negative_reasons.json, so the page prints the same sentence the terminal does
  // instead of a copy that drifts. A code with no entry says nothing: a guessed explanation is
  // worse than a missing one.
  async function loadNegativeReasons() {
    try {
      const res = await fetch("./data/negative_reasons.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`negative_reasons.json ${res.status}`);
      const payload = await res.json();
      state.negativeReasons = (payload && payload.reasons) || {};
    } catch (err) {
      console.warn("negative-weight reasons unavailable", err);
    }
  }

  async function loadScoreScale() {
    try {
      const res = await fetch("./data/score_scale.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`score_scale.json ${res.status}`);
      state.scoreScale = await res.json();
    } catch (err) {
      console.warn("score scale unavailable", err);
    }
  }

  function negativeReason(f) {
    if (!(Number(f.contribution || 0) < 0)) return "";
    return state.negativeReasons[f.code] || "";
  }

  // The evidence contributions add up to a number that is not the score: 17.49 of them under a
  // verdict of 100. The bridge is the engine's - a clamped logit mapped linearly onto 0-100, then
  // two ceilings - and none of it is typed here: docs/data/score_scale.json carries the span, the
  // anchor scores, the thresholds and the ceilings, rendered from phishscope/scoring.py by
  // scripts/build_score_arithmetic.py. When the analysis says its model is not the fitted one this
  // returns null and the page says nothing, because the fallback maps raw through a different
  // curve and a sentence built on this one would describe a model the reader is not looking at.
  function ceilingFor(a, scale, linear, score) {
    if (!(score < linear)) return null;
    const ceilings = scale.ceilings || {};
    const thresholds = scale.thresholds || {};
    const noEvidence = new Set(scale.no_evidence_codes || []);
    const anchors = new Set(scale.anchor_codes || []);
    const findings = a.findings || [];
    const argued = evidenceFor(findings);
    if (!argued.length) {
      return {
        why: `no signal argues for risk, and the suspicious threshold is ${thresholds.suspicious}, less one`,
        value: ceilings.no_substantive_evidence,
      };
    }
    if (argued.every((f) => noEvidence.has(f.code))) {
      return {
        why: `the only signal is that the message has no body, and the malicious threshold is ${thresholds.malicious}, less one`,
        value: ceilings.only_no_evidence_codes,
      };
    }
    if (findings.some((f) => f.code === "bulk_marketing") && !findings.some((f) => anchors.has(f.code))) {
      return {
        why: `the message is bulk marketing with nothing anchoring it to a false identity or a failed check, and the malicious threshold is ${thresholds.malicious}, less one`,
        value: ceilings.bulk_marketing_no_anchor,
      };
    }
    return { why: "a ceiling this page cannot name from the served data", value: score };
  }

  function scoreArithmetic(a) {
    const sd = (a && a.score_detail) || {};
    const scale = state.scoreScale;
    if (!scale || !scale.logit_span) return null;
    if (sd.model && scale.model && sd.model !== scale.model) return null;
    if (sd.raw_points == null || sd.intercept == null || sd.contributions_total == null) return null;
    const span = Number(scale.logit_span);
    if (!isFinite(span) || span <= 0) return null;
    const contributions = Number(sd.contributions_total);
    const intercept = Number(sd.intercept);
    // The raw logit is the sum of the two parts as the record publishes them, three decimals
    // each, so the sentence adds up for a reader who does the addition. score_detail.raw_points
    // is the same sum before those two roundings and can differ from it in the third decimal;
    // that gap is the published rounding width, not a different number, and the score below is
    // the engine's.
    const raw = Number((contributions + intercept).toFixed(3));
    const clamped = Math.max(-span, Math.min(span, raw));
    const linear = Math.round(100 * (clamped + span) / (2 * span));
    const score = Number(a.score);
    // What a reader gets by adding the column: each row is printed to two decimals, so their sum
    // is not the unrounded total and can differ from it by up to half a hundredth per row. The
    // sentence states that sum when it differs, because a reader who adds the column will find it
    // and the difference has to be explained on the page rather than left as a gap.
    const rows = (a.findings || []).map((f) => Number(Number(f.contribution || 0).toFixed(2)));
    const columnSum = Number(rows.reduce((total, value) => total + value, 0).toFixed(2));
    return {
      contributions,
      columnSum,
      rowCount: rows.length,
      intercept,
      raw,
      statedRaw: Number(sd.raw_points),
      span,
      clamped,
      linear,
      score,
      ceiling: ceilingFor(a, scale, linear, score),
    };
  }

  function scoreArithmeticSentence(a) {
    const m = scoreArithmetic(a);
    if (!m) return "";
    // Three decimals, which is the precision the record publishes the parts at, and no trailing
    // zeros: the reader is going to add these numbers, so they have to add up as printed.
    const n = (x) => String(Number(Number(x).toFixed(3)));
    const added = m.rowCount > 0 && Math.abs(m.columnSum - m.contributions) >= 0.005
      ? ` (the evidence rows are rounded to two decimals, so adding them gives ${n(m.columnSum)})`
      : "";
    const head = `${n(m.contributions)} in contributions${added} plus an intercept of `
      + `${n(m.intercept)} gives ${n(m.raw)} raw`;
    const scaleText = `the scale runs linearly from -${n(m.span)} to +${n(m.span)}`;
    if (m.ceiling) {
      return `${head}; ${scaleText} and maps that to ${m.linear}/100, but ${m.ceiling.why}, so `
        + `the score is held at ${m.score}.`;
    }
    if (m.raw > m.span) {
      return `${head}; ${scaleText}, so that is above the top of the scale and the score is `
        + `${m.score}/100 - the top of the scale, not a percentage.`;
    }
    if (m.raw < -m.span) {
      return `${head}; ${scaleText}, so that is below the bottom of the scale and the score is `
        + `${m.score}/100.`;
    }
    return `${head}; ${scaleText}, so the score is ${m.score}/100 - the position on that scale, `
      + `not a percentage.`;
  }

  function addIncident(analysis, origin, suppliedAs) {
    const id = `live-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const incident = {
      id,
      analysis,
      received: new Date().toISOString(),
      origin,
      label: "unknown",
      suppliedAs: suppliedAs || "pasted message",
    };
    state.incidents.unshift(incident);
    state.incidents.sort((a, b) => b.analysis.score - a.analysis.score);
    state.selectedId = id;
    // The visitor's own message is the thing on screen: the precomputed sample
    // queue steps aside until they ask for it back.
    if (origin === "live") state.mineOnly = true;
    renderAll();
    return incident;
  }


  // ---------------------------------------------------------------- stream
  // `phishscope stream --jsonl` writes one finding per line. The console takes
  // those rows as they are: it counts what the file says and never recomputes a
  // verdict, so a screenshot of this view and the file on disk cannot disagree.
  function streamRowToIncident(row, index) {
    const email = {
      from_address: row.from || "",
      from_domain: row.from_domain || "",
      subject: row.subject || "(no subject)",
    };
    return {
      id: `stream-${index}-${row.ts || ""}`,
      analysis: {
        tool: { name: "phishscope", version: "stream" },
        source: row.source || "",
        score: row.score,
        verdict: row.verdict,
        action: row.action || "",
        email,
        authentication: { findings: [] },
        content: { findings: [] },
        urls: [],
        attachments: [],
        findings: (row.top_findings || []).map((f) => ({ ...f, contribution: 0 })),
        score_detail: { raw_points: row.static_score, model: "fitted", categories: {} },
      },
      received: row.ts || null,
      origin: "stream",
      label: "",
      sensor: row.sensor || "unknown",
      suppressed: !!row.suppressed,
      staticScore: row.static_score,
      adjustment: row.adjustment,
    };
  }

  function loadStreamRows(rows, label) {
    const incidents = rows
      .filter((row) => row && typeof row === "object" && "score" in row)
      .map((row, index) => streamRowToIncident(row, index));
    const keep = state.incidents.filter((incident) => incident.origin !== "stream");
    state.incidents = keep.concat(incidents).sort((a, b) => b.analysis.score - a.analysis.score);
    state.streamRows = rows;
    state.sensorFilter = "all";
    $("#streamStatus").textContent = `${incidents.length} findings from ${label}`;
    renderAll();
    renderSensors();
    renderRuleSamples();
  }

  function renderSensors() {
    const bySensor = new Map();
    for (const incident of state.incidents) {
      if (incident.origin !== "stream") continue;
      const key = incident.sensor || "unknown";
      const row = bySensor.get(key) || { messages: 0, flagged: 0, suppressed: 0, domains: new Set() };
      row.messages += 1;
      if (incident.analysis.verdict === "malicious" || incident.analysis.verdict === "suspicious") row.flagged += 1;
      if (incident.suppressed) row.suppressed += 1;
      if (incident.analysis.email && incident.analysis.email.from_domain) row.domains.add(incident.analysis.email.from_domain);
      bySensor.set(key, row);
    }
    const body = $("#sensorBody");
    if (!bySensor.size) {
      body.innerHTML = '<tr><td colspan="5" class="meta">No stream findings loaded. Load a findings.jsonl, or the committed sample.</td></tr>';
      $("#countSensors").textContent = "0";
      return;
    }
    body.innerHTML = Array.from(bySensor.entries()).map(([sensor, row]) => `
      <tr data-sensor="${esc(sensor)}" class="${state.sensorFilter === sensor ? "sel" : ""}" style="cursor:pointer">
        <td><b>${esc(sensor)}</b></td>
        <td>${row.messages}</td>
        <td>${row.flagged}</td>
        <td>${row.suppressed}</td>
        <td>${row.domains.size}</td>
      </tr>`).join("");
    $$("#sensorBody tr").forEach((tr) => tr.addEventListener("click", () => {
      const sensor = tr.dataset.sensor;
      state.sensorFilter = state.sensorFilter === sensor ? "all" : sensor;
      renderSensors();
      showView("queue");
      renderQueue();
    }));
    $("#countSensors").textContent = String(bySensor.size);
  }

  async function loadCommittedSample() {
    try {
      const res = await fetch("./data/stream-sample.jsonl", { cache: "no-store" });
      if (!res.ok) throw new Error(`stream-sample.jsonl ${res.status}`);
      const text = await res.text();
      const rows = text.split("\n").filter((line) => line.trim()).map((line) => JSON.parse(line));
      loadStreamRows(rows, "the committed sample");
    } catch (err) {
      $("#streamStatus").textContent = `could not load the sample: ${err.message}`;
    }
  }

  // ---------------------------------------------------------------- authoring
  // The rule the console writes is the file phishscope/detectors.py reads, with
  // the same validation. There is no commit button and no credential here: the
  // analyst takes the file and commits it, and the command to do that is shown.
  const CODE_RE = /^[a-z][a-z0-9_]{2,40}$/;

  function ruleFromForm() {
    const codes = ($("#ruleCodes").value || "")
      .split(",").map((code) => code.trim().toLowerCase()).filter(Boolean);
    return {
      version: 1,
      name: ($("#ruleName").value || "").trim(),
      codes,
      require_all: $("#ruleAll").checked,
      min_score: Number($("#ruleFloor").value || 0),
      note: ($("#ruleNote").value || "").trim(),
      author: "Samrudh2006",
    };
  }

  function validateRule(rule) {
    const problems = [];
    if (!rule.name) problems.push("name is required");
    else if (rule.name.length < 3) problems.push("name must be at least 3 characters");
    if (!rule.codes.length) problems.push("at least one evidence code is required");
    for (const code of rule.codes) {
      if (!CODE_RE.test(code)) problems.push(`not an evidence code: ${code}`);
    }
    if (!Number.isInteger(rule.min_score) || rule.min_score < 0 || rule.min_score > 100) {
      problems.push("score floor must be a whole number from 0 to 100");
    }
    if (rule.note.length > 400) problems.push("the note is longer than 400 characters");
    return problems;
  }

  function ruleSlug(name) {
    return (name || "detector").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "detector";
  }

  function renderRuleSamples() {
    const select = $("#ruleSample");
    if (!select) return;
    const options = state.incidents.slice(0, 60).map((incident) => {
      const email = incident.analysis.email || {};
      const label = `${incident.analysis.score} ${esc((email.subject || "(no subject)").slice(0, 44))} - ${esc(email.from_address || "-")}`;
      return `<option value="${incident.id}">${label}</option>`;
    });
    select.innerHTML = options.join("") || '<option value="">no findings loaded</option>';
  }

  function runRule() {
    const rule = ruleFromForm();
    const problems = validateRule(rule);
    const out = $("#ruleResult");
    if (problems.length) {
      out.innerHTML = `<b>The rule is not valid yet:</b><ul>${problems.map((p) => `<li>${esc(p)}</li>`).join("")}</ul>`;
      return null;
    }
    const id = $("#ruleSample").value;
    const incident = state.incidents.find((row) => row.id === id) || state.incidents[0];
    if (!incident) {
      out.innerHTML = "Load a finding first (Live scan, Replay or a stream file), then run the rule against it.";
      return null;
    }
    const present = (incident.analysis.findings || []).map((finding) => finding.code);
    const matched = rule.codes.filter((code) => present.includes(code));
    const missing = rule.codes.filter((code) => !present.includes(code));
    const codeGate = rule.require_all ? missing.length === 0 : matched.length > 0;
    const scoreGate = Number(incident.analysis.score) >= rule.min_score;
    const hit = codeGate && scoreGate;
    const reasons = [];
    if (!codeGate) reasons.push(rule.require_all ? `missing evidence: ${missing.join(", ")}` : "none of the named evidence fired");
    if (!scoreGate) reasons.push(`score ${incident.analysis.score} is below the floor of ${rule.min_score}`);
    out.innerHTML = `
      <div><span class="stamp ${hit ? "malicious" : "benign"}">${hit ? "matches" : "does not match"}</span>
      score ${incident.analysis.score}, ${esc(incident.analysis.email ? incident.analysis.email.from_address : "")}</div>
      <div class="meta">evidence present: ${matched.length ? esc(matched.join(", ")) : "none of the rule's codes"}${missing.length ? ` &middot; missing: ${esc(missing.join(", "))}` : ""}</div>
      ${reasons.length ? `<div class="meta">${esc(reasons.join("; "))}</div>` : ""}`;
    return { rule, hit, matched, missing, incident };
  }

  function exportRule() {
    const result = runRule();
    if (!result) return;
    const slug = ruleSlug(result.rule.name);
    const payload = JSON.stringify(result.rule, null, 2) + "\n";
    const blob = new Blob([payload], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `${slug}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 2000);
    const file = $("#ruleFile");
    file.hidden = false;
    file.textContent = `rules/${slug}.json\n\n${payload}\nThen commit it yourself:\n`
      + `  git add rules/${slug}.json\n`
      + `  git commit -m "feat(rules): add the ${slug} detector"\n\n`
      + `And it runs everywhere the engine runs:\n`
      + `  phishscope detectors --dir rules --file message.eml`;
    toast(`downloaded ${slug}.json`);
  }

  // ---------------------------------------------------------------- filtering
  function visibleIncidents() {
    const q = state.query.trim().toLowerCase();
    return state.incidents.filter((incident) => {
      const a = incident.analysis;
      const status = statusOf(incident.id).status;
      if (state.mineOnly && incident.origin !== "live") return false;
      if (state.sensorFilter !== "all" && incident.sensor !== state.sensorFilter) return false;
      if (state.band !== "all" && a.verdict !== state.band) return false;
      if (state.status === "open" && status !== "open") return false;
      if (state.status === "closed" && status !== "closed") return false;
      if (state.status === "fp" && status !== "fp") return false;
      if (!q) return true;
      const haystack = [
        a.email && a.email.from_address, a.email && a.email.from_display,
        a.email && a.email.subject, a.email && a.email.from_domain,
        a.email && a.email.reply_to && a.email.reply_to.join(" "),
        (a.findings || []).map((f) => `${f.code} ${f.note}`).join(" "),
        (a.urls || []).map((u) => `${u.host} ${u.flags.join(" ")}`).join(" "),
        incident.origin, incident.label,
      ].join(" ").toLowerCase();
      return haystack.includes(q);
    });
  }

  // ---------------------------------------------------------------- render
  function renderCounts() {
    const counts = { malicious: 0, suspicious: 0, benign: 0, open: 0, closed: 0, fp: 0 };
    for (const incident of state.incidents) {
      counts[incident.analysis.verdict] = (counts[incident.analysis.verdict] || 0) + 1;
      const status = statusOf(incident.id).status;
      if (status === "open") counts.open += 1;
      if (status === "closed") counts.closed += 1;
      if (status === "fp") counts.fp += 1;
    }
    $("#countOpen").textContent = counts.open;
    $("#countMalicious").textContent = counts.malicious;
    $("#countSuspicious").textContent = counts.suspicious;
    $("#countBenign").textContent = counts.benign;
    $("#countClosed").textContent = counts.closed + counts.fp;
    const total = state.incidents.length;
    const phish = counts.malicious + counts.suspicious;
    $("#footStats").textContent = `${total} incidents loaded - ${phish} flagged (${total ? Math.round((phish / total) * 100) : 0}%) - ${counts.open} open`;
  }

  function statusTag(id) {
    const s = statusOf(id);
    if (s.status === "fp") return `<span class="tag fp">false positive</span>`;
    if (s.status === "closed") return `<span class="tag closed">closed</span>`;
    if (s.assignee) return `<span class="tag assigned">${esc(s.assignee)}</span>`;
    return `<span class="tag">open</span>`;
  }

  function renderQueue() {
    const mine = state.incidents.filter((incident) => incident.origin === "live");
    const ownBar = $("#ownBar");
    if (ownBar) {
      ownBar.hidden = !state.mineOnly;
      if (state.mineOnly) {
        const sample = state.incidents.filter((incident) => incident.origin !== "live").length;
        const btn = document.getElementById("btnShowSample");
        if (btn) btn.textContent = `Show the ${sample}-message sample queue`;
        const latest = mine[0];
        $("#ownBarText").textContent = mine.length === 1
          ? `- ${latest ? latest.suppliedAs : "your message"}, the only row here until you bring the sample back.`
          : `- ${mine.length} messages you supplied; the precomputed sample rows are hidden.`;
      }
    }
    // the badge names what the list is: the precomputed sample, or the visitor's
    // own run. Leaving it saying "precomputed results" over a single live row
    // would be the exact confusion this change exists to remove.
    const badge = document.getElementById("preBadge");
    if (badge) {
      badge.textContent = state.mineOnly ? "your result" : "precomputed results";
      badge.title = state.mineOnly
        ? "This row is your own message, analysed in this tab just now."
        : "These verdicts were computed ahead of time by this engine on the evaluation corpus, not in your browser now. Use Live scan for your own message.";
    }
    const rows = visibleIncidents();
    const body = $("#queueBody");
    body.innerHTML = rows.map((incident) => {
      const a = incident.analysis;
      const email = a.email || {};
      const selected = incident.id === state.selectedId ? " sel" : "";
      const origin = incident.origin === "live" ? '<span class="tag">live</span>'
        : (incident.origin === "stream" ? `<span class="tag">${esc(incident.sensor || "stream")}</span>` : "");
      const suppressed = incident.suppressed ? '<span class="tag">suppressed</span>' : "";
      return `<tr data-id="${incident.id}" class="${selected.trim()}">
        <td><span class="score">${a.score}</span></td>
        <td><span class="stamp ${a.verdict}">${a.verdict}</span></td>
        <td>
          <div class="subj">${esc(email.subject || "(no subject)")}</div>
          <div class="meta">${esc(email.from_address || "-")} ${origin} ${suppressed}</div>
        </td>
        <td>${statusTag(incident.id)}</td>
      </tr>`;
    }).join("");
    $("#queueEmpty").hidden = rows.length !== 0;
    $$("#queueBody tr").forEach((tr) => {
      tr.addEventListener("click", () => selectIncident(tr.dataset.id));
    });
  }

  function authPill(result) {
    const value = (result || "none").toLowerCase();
    const cls = value === "pass" ? "pass" : (["fail", "softfail", "permerror"].includes(value) ? "fail" : "none");
    return `<span class="pill ${cls}">${esc(value)}</span>`;
  }

  function renderOwnStrip(incident) {
    const strip = $("#dOwn");
    if (!strip) return;
    if (!incident || incident.origin !== "live") {
      strip.hidden = true;
      strip.textContent = "";
      return;
    }
    const when = incident.received ? new Date(incident.received) : null;
    const stamp = when && !Number.isNaN(when.getTime())
      ? when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : "";
    strip.hidden = false;
    strip.innerHTML = `<strong>This result is for the message you supplied: ${esc(incident.suppliedAs || "your message")}</strong>`
      + `<span>Analysed in this tab${stamp ? ` at ${esc(stamp)}` : ""} - nothing was uploaded, and it is not a precomputed row.</span>`;
  }

  function renderDetail() {
    const incident = state.incidents.find((i) => i.id === state.selectedId);
    $("#detailEmpty").hidden = !!incident;
    $("#detailContent").hidden = !incident;
    document.getElementById("queueWrap").classList.toggle("detail-open", !!incident);
    if (!incident) {
      renderOwnStrip(null);
      return;
    }

    renderOwnStrip(incident);
    const a = incident.analysis;
    const email = a.email || {};
    const auth = a.authentication || {};
    $("#dScore").textContent = a.score;
    const stamp = $("#dStamp");
    stamp.textContent = a.verdict;
    stamp.className = `stamp ${a.verdict}`;
    const status = statusOf(incident.id);
    $("#dStatus").textContent = status.status === "fp" ? "false positive" : status.status;
    $("#dSource").textContent = incident.origin === "live" ? "live scan" : "replay capture";
    $("#dSubject").textContent = email.subject || "(no subject)";
    $("#dFrom").textContent = `${email.from_display || ""} <${email.from_address || "-"}>`;

    const headerRows = [
      ["From", `${email.from_display || ""} <${email.from_address || "-"}>`],
      ["Reply-To", (email.reply_to || []).join(", ") || "-"],
      ["Return-Path", email.return_path || "-"],
      ["From domain", email.from_domain || "-"],
      ["Date", email.date || "-"],
      ["Message-ID", email.message_id || "-"],
      ["Received hops", email.received_hops],
      ["Body", `${fmtBytes(email.text_bytes)} text / ${fmtBytes(email.html_bytes)} html`],
    ];
    $("#dHeaders").innerHTML = headerRows
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v == null ? "-" : v)}</dd>`).join("");

    const spf = auth.spf ? auth.spf.result : "none";
    const dmarc = auth.dmarc ? auth.dmarc.result : "none";
    const dkimPass = (auth.dkim || []).some((d) => d.result === "pass");
    const dkim = (auth.dkim || []).length ? (dkimPass ? "pass" : auth.dkim[0].result) : "none";
    $("#dAuth").innerHTML = [
      ["SPF", spf, auth.spf && auth.spf.domain ? `identity ${auth.spf.domain}` : "no identity recorded"],
      ["DKIM", dkim, `${plural((auth.signatures || []).length, "signature")}, aligned=${auth.dkim_aligned === null ? "n/a" : auth.dkim_aligned}`],
      ["DMARC", dmarc, auth.dmarc && auth.dmarc.detail ? auth.dmarc.detail : "no action recorded"],
      ["Composite", auth.compauth || "none", "Outlook compauth"],
    ].map(([mech, result, note]) => `<div class="authrow"><span class="mech">${mech}</span>${authPill(result)}<span class="meta">${esc(note)}</span></div>`).join("");

    const findings = (a.findings || []).slice(0, 14);
    $("#dFindings").innerHTML = findings.length
      ? findings.map((f) => {
        const line = `<div class="finding"><span class="w">${f.contribution >= 0 ? "+" : ""}${Number(f.contribution || 0).toFixed(2)}</span><span class="cat">${esc(f.category)}</span><span>${esc(f.note)}</span></div>`;
        const why = negativeReason(f);
        // Under the line, the way the CLI prints it, and not in a title attribute: the reader
        // who is not looking for the explanation still reads it.
        return why
          ? `<div class="finding-block">${line}<div class="finding-why">already counted: ${esc(why)}</div></div>`
          : line;
      }).join("")
      : '<div class="meta">No positive findings.</div>';
    const mathSentence = scoreArithmeticSentence(a);
    const mathEl = document.getElementById("dScoreMath");
    if (mathEl) {
      mathEl.hidden = !mathSentence;
      mathEl.textContent = mathSentence;
    }

    const urls = (a.urls || []).filter((u) => u.flags && u.flags.length).slice(0, 12);
    $("#dUrlsSection").hidden = urls.length === 0;
    $("#dUrls").innerHTML = urls.map((u) => `<tr><td>${u.score}</td><td>${esc(u.host || u.url)}</td><td>${esc((u.flags || []).join(", "))}</td></tr>`).join("");

    const atts = a.attachments || [];
    $("#dAttSection").hidden = atts.length === 0;
    $("#dAtts").innerHTML = atts.map((att) => `<tr><td>${esc(att.filename || "(unnamed)")}</td><td>${esc(att.content_type)}</td><td>${esc((att.sha256 || "").slice(0, 16))}...</td><td>${esc((att.flags || []).join(", ") || "-")}</td></tr>`).join("");

    const notes = [];
    if (status.reason) notes.push(`False-positive reason: ${status.reason}`);
    if (status.assignee) notes.push(`Assigned to: ${status.assignee}`);
    if (status.updated) notes.push(`Last update: ${new Date(status.updated).toLocaleString()}`);
    $("#dNotesSection").hidden = notes.length === 0;
    $("#dNotes").innerHTML = notes.map((n) => `<div>${esc(n)}</div>`).join("");

    $("#btnBack").style.display = window.matchMedia("(max-width: 1080px)").matches ? "" : "none";
  }

  function renderAll() {
    renderCounts();
    renderQueue();
    renderDetail();
    renderSensors();
  }

  function selectIncident(id) {
    state.selectedId = id;
    renderQueue();
    renderDetail();
  }

  function move(delta) {
    const rows = visibleIncidents();
    if (!rows.length) return;
    const index = rows.findIndex((r) => r.id === state.selectedId);
    const next = index === -1 ? 0 : Math.min(rows.length - 1, Math.max(0, index + delta));
    selectIncident(rows[next].id);
  }

  // ---------------------------------------------------------------- modal
  const modal = {
    open(title, help, fieldHtml, onSave) {
      $("#modalTitle").textContent = title;
      $("#modalHelp").textContent = help;
      $("#modalField").innerHTML = fieldHtml;
      $("#modal").classList.add("open");
      const ok = $("#modalOk");
      ok.textContent = "Save";
      ok.onclick = () => {
        const values = {};
        $$("#modalField [data-name]").forEach((el) => { values[el.dataset.name] = el.value; });
        this.close();
        onSave(values);
      };
      const first = $("#modalField input, #modalField textarea, #modalField select");
      if (first) first.focus();
    },
    close() { $("#modal").classList.remove("open"); },
  };

  // ---------------------------------------------------------------- actions
  function currentIncident() {
    return state.incidents.find((i) => i.id === state.selectedId) || null;
  }

  function markFalsePositive() {
    const incident = currentIncident();
    if (!incident) return;
    modal.open(
      "Mark as false positive",
      "The incident is closed and recorded as a detector error. The reason is kept with the incident and included in the exported ticket.",
      '<textarea data-name="reason" rows="3" placeholder="Why is this benign? e.g. legitimate vendor newsletter, expected invoice"></textarea>',
      (values) => {
        setStatus(incident.id, { status: "fp", reason: values.reason || "(no reason given)" });
        toast("Marked false positive");
      },
    );
  }

  function assign() {
    const incident = currentIncident();
    if (!incident) return;
    const current = statusOf(incident.id).assignee || "";
    modal.open(
      "Assign incident",
      "Assign the incident to an analyst. The queue shows the assignee immediately.",
      `<select data-name="assignee">
         <option value="analyst.a"${current === "analyst.a" ? " selected" : ""}>analyst.a</option>
         <option value="analyst.b"${current === "analyst.b" ? " selected" : ""}>analyst.b</option>
         <option value="soc-lead"${current === "soc-lead" ? " selected" : ""}>soc-lead</option>
         <option value=""${current === "" ? " selected" : ""}>Unassigned</option>
       </select>`,
      (values) => {
        setStatus(incident.id, { assignee: values.assignee });
        toast(values.assignee ? `Assigned to ${values.assignee}` : "Unassigned");
      },
    );
  }

  function closeIncident() {
    const incident = currentIncident();
    if (!incident) return;
    setStatus(incident.id, { status: "closed" });
    toast("Incident closed");
  }

  // A finding argues in a direction, and a ticket that lists one column of signed
  // numbers makes the reader work out which is which. The engine tags each finding
  // with its direction; the fallback keeps an older payload readable.
  function directionOf(f) {
    if (f.direction) return f.direction;
    const c = Number(f.contribution || 0);
    if (c < 0 || (c === 0 && Number(f.points || 0) < 0)) return "against";
    if (c === 0 && Number(f.points || 0) === 0) return "neutral";
    return "for";
  }

  function evidenceFor(findings) {
    return (findings || []).filter((f) => directionOf(f) === "for")
      .sort((x, y) => Number(y.contribution || 0) - Number(x.contribution || 0));
  }

  function evidenceAgainst(findings) {
    return (findings || []).filter((f) => directionOf(f) === "against")
      .sort((x, y) => Number(x.contribution || 0) - Number(y.contribution || 0));
  }

  function labelled(findings) {
    return (findings || []).filter((f) => directionOf(f) === "neutral");
  }

  function findingLine(f) {
    const c = Number(f.contribution || 0);
    const shown = (c >= 0 ? "+" : "") + c.toFixed(2);
    return `- ${shown} [${f.category}] ${f.note}`;
  }

  // A subject line is written by the sender, and a pipe closes a Markdown table cell
  // early while a newline ends the row. The ticket is a document someone else reads,
  // so the value is escaped for the format rather than pasted into it.
  function mdCell(value) {
    return String(value == null ? "" : value).replace(/\r\n|\r|\n/g, " ").replace(/\|/g, "\\|");
  }

  function ticketMarkdown(incident) {
    const a = incident.analysis;
    const email = a.email || {};
    const auth = a.authentication || {};
    const status = statusOf(incident.id);
    const lines = [
      `# PhishScope ticket - ${a.verdict.toUpperCase()} (${a.score}/100)`,
      "",
      `- Ticket: ${incident.id}`,
      `- Generated: ${new Date().toISOString()}`,
      `- Engine: PhishScope ${a.tool ? a.tool.version : "1.0.2"} (${a.score_detail ? a.score_detail.model : "fitted"} model)`,
      `- Status: ${status.status}${status.assignee ? ` / ${status.assignee}` : ""}`,
      status.reason ? `- False-positive reason: ${status.reason}` : "",
      "",
      "## Message",
      "",
      `| Field | Value |`,
      `| --- | --- |`,
      `| From | ${email.from_display || ""} <${email.from_address || ""}> |`,
      `| Reply-To | ${mdCell((email.reply_to || []).join(", ") || "-")} |`,
      `| Return-Path | ${mdCell(email.return_path || "-")} |`,
      `| Subject | ${mdCell(email.subject || "-")} |`,
      `| Date | ${mdCell(email.date || "-")} |`,
      `| Message-ID | ${mdCell(email.message_id || "-")} |`,
      "",
      "## Authentication",
      "",
      `- SPF: ${auth.spf ? auth.spf.result : "none"}`,
      `- DKIM: ${(auth.dkim || []).length ? (auth.dkim.some((d) => d.result === "pass") ? "pass" : auth.dkim[0].result) : "none"} (${(auth.signatures || []).length} signatures)`,
      `- DMARC: ${auth.dmarc ? auth.dmarc.result : "none"}`,
      "",
      ...(scoreArithmeticSentence(a) ? ["", `- Score arithmetic: ${scoreArithmeticSentence(a)}`] : []),
      "",
      "## Evidence for the verdict",
      "",
      ...evidenceFor(a.findings).map(findingLine),
      ...(evidenceFor(a.findings).length ? [] : ["None."]),
      "",
      "## Evidence against the verdict",
      "",
      ...evidenceAgainst(a.findings).flatMap((f) => {
        const why = negativeReason(f);
        return why ? [findingLine(f), `  already counted: ${why}`] : [findingLine(f)];
      }),
      ...(evidenceAgainst(a.findings).length ? [] : ["None: every signal above argues for this verdict."]),
      ...(labelled(a.findings).length
        ? ["", "## What the message is, without moving the score", "", ...labelled(a.findings).map(findingLine)]
        : []),
      "",
      "## Links",
      "",
      ...((a.urls || []).filter((u) => (u.flags || []).length).slice(0, 10).map((u) => `- ${u.host} (${u.flags.join(", ")})`)),
      "",
      `Recommended action: ${a.action}`,
      "",
    ];
    return lines.filter((l) => l !== "").join("\n");
  }

  function exportTicket() {
    const incident = currentIncident();
    if (!incident) return;
    const markdown = ticketMarkdown(incident);
    // Show the ticket before it leaves the console: the analyst reads exactly
    // what will be attached to the incident.
    modal.open(
      "Ticket preview",
      "This is the Markdown ticket for the incident, with its status and evidence. Download writes it to disk.",
      `<pre id="ticketPreview" style="max-height:46vh;overflow:auto;background:#f3f1ec;border:1px solid #d9d5cb;border-radius:6px;padding:10px;font-family:var(--mono);font-size:11.5px;white-space:pre-wrap">${esc(markdown)}</pre>`,
      () => downloadTicket(incident, markdown),
    );
    const ok = document.getElementById("modalOk");
    if (ok) ok.textContent = "Download";
  }

  function downloadTicket(incident, markdown) {
    const blob = new Blob([markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `phishscope-ticket-${incident.id}.md`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast("Ticket exported");
  }

  // ---------------------------------------------------------------- ui glue
  let toastTimer = null;
  function toast(message) {
    const el = $("#toast");
    el.textContent = message;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 1800);
  }

  function showView(name) {
    $$(".view").forEach((v) => v.classList.remove("active"));
    $(`#view-${name}`).classList.add("active");
    $$(".navbtn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    if (location.hash !== `#${name}`) history.replaceState(null, "", `#${name}`);
    if (name === "queue") renderAll();
    if (name === "sensors") {
      // Open the view with the committed sample already loaded, so the table
      // shows real stream output instead of an empty state nobody can read.
      renderSensors();
      if (!state.streamRows.length) loadCommittedSample();
    }
    if (name === "author") {
      renderRuleSamples();
      prefillRule();
    }
  }

  function prefillRule() {
    if ($("#ruleName").value) return;
    $("#ruleName").value = "Authentication failure with a risky link";
    $("#ruleCodes").value = "dmarc_fail, risky_url";
    $("#ruleAll").checked = true;
    $("#ruleFloor").value = "40";
    $("#ruleNote").value = "DMARC failed and a link carried risk flags; both together are what this team wants in the queue.";
    if (state.incidents.length) runRule();
  }

  function bind() {
    $$(".navbtn[data-view]").forEach((btn) => btn.addEventListener("click", () => showView(btn.dataset.view)));
    $$(".navbtn[data-filter]").forEach((btn) => btn.addEventListener("click", () => {
      const band = btn.dataset.filter;
      if (band === "closed") { state.status = "closed"; state.band = "all"; }
      else { state.status = "open"; state.band = band; }
      $("#statusFilter").value = state.status;
      $$(".chip[data-band]").forEach((c) => c.classList.toggle("on", c.dataset.band === state.band));
      showView("queue");
      renderAll();
    }));
    $$(".chip[data-band]").forEach((chip) => chip.addEventListener("click", () => {
      state.band = chip.dataset.band;
      $$(".chip[data-band]").forEach((c) => c.classList.toggle("on", c === chip));
      renderQueue();
    }));
    $("#statusFilter").addEventListener("change", (event) => {
      state.status = event.target.value;
      renderQueue();
    });
    $("#searchInput").addEventListener("input", (event) => {
      state.query = event.target.value;
      renderQueue();
    });
    $("#btnFp").addEventListener("click", markFalsePositive);
    $("#btnAssign").addEventListener("click", assign);
    $("#btnClose").addEventListener("click", closeIncident);
    $("#btnExport").addEventListener("click", exportTicket);
    $("#btnBack").addEventListener("click", () => {
      state.selectedId = null;
      renderAll();
    });
    $("#streamInput").addEventListener("change", async (event) => {
      const file = event.target.files && event.target.files[0];
      if (!file) return;
      const text = await file.text();
      const rows = text.split("\n").filter((line) => line.trim()).map((line) => {
        try { return JSON.parse(line); } catch (err) { return null; }
      }).filter(Boolean);
      loadStreamRows(rows, file.name);
    });
    $("#btnLoadStreamSample").addEventListener("click", loadCommittedSample);
    $("#btnClearStream").addEventListener("click", () => {
      state.incidents = state.incidents.filter((incident) => incident.origin !== "stream");
      state.streamRows = [];
      state.sensorFilter = "all";
      $("#streamStatus").textContent = "no stream findings loaded";
      renderAll();
    });
    const showSample = document.getElementById("btnShowSample");
    if (showSample) {
      showSample.addEventListener("click", () => {
        state.mineOnly = false;
        state.selectedId = null;
        renderAll();
        toast("Sample queue back. Your own messages are still in it, tagged live.");
      });
    }
    $("#btnRunRule").addEventListener("click", runRule);
    $("#btnExportRule").addEventListener("click", exportRule);
    $("#modalCancel").addEventListener("click", () => modal.close());
    $("#modal").addEventListener("click", (event) => { if (event.target.id === "modal") modal.close(); });

    document.addEventListener("keydown", (event) => {
      const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
      if (event.key === "Escape") { modal.close(); return; }
      if (typing) return;
      if (event.key === "/") { event.preventDefault(); $("#searchInput").focus(); return; }
      if (event.key === "j") { event.preventDefault(); move(1); return; }
      if (event.key === "k") { event.preventDefault(); move(-1); return; }
      if (!currentIncident()) return;
      if (event.key === "f") { event.preventDefault(); markFalsePositive(); }
      if (event.key === "c") { event.preventDefault(); closeIncident(); }
      if (event.key === "e") { event.preventDefault(); exportTicket(); }
      if (event.key === "Enter") { showView("queue"); }
    });
  }

  // ---------------------------------------------------------------- boot
  window.PhishScope = window.PhishScope || {};
  window.PhishScope.state = state;
  window.PhishScope.addIncident = addIncident;
  window.PhishScope.selectIncident = selectIncident;
  window.PhishScope.showView = showView;
  window.PhishScope.toast = toast;
  window.PhishScope.renderAll = renderAll;
  window.PhishScope.esc = esc;
  window.PhishScope.loadStreamRows = loadStreamRows;
  window.PhishScope.renderSensors = renderSensors;
  window.PhishScope.ruleFromForm = ruleFromForm;
  window.PhishScope.validateRule = validateRule;
  window.PhishScope.ruleSlug = ruleSlug;
  window.PhishScope.scoreArithmeticSentence = scoreArithmeticSentence;

  async function boot() {
    loadStore();
    bind();
    await Promise.all([loadReplay(), loadNegativeReasons(), loadScoreScale()]);
    renderAll();
    if (state.incidents.length) selectIncident(state.incidents[0].id);
    // A deep link (#sensors, #author, #replay) opens that view directly.
    const wanted = (location.hash || "").replace("#", "");
    if (wanted && document.getElementById(`view-${wanted}`)) showView(wanted);
    document.dispatchEvent(new CustomEvent("phishscope:ready"));
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
