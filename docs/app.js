/* PhishScope console: queue, incident detail, analyst actions.
   Standalone static app. No framework, no build step. */
(() => {
  "use strict";

  const STORE_KEY = "phishscope.state.v1";
  const state = {
    incidents: [],            // {id, analysis, received, source, origin}
    statuses: {},             // id -> {status, assignee, reason, updated}
    selectedId: null,
    band: "all",
    status: "open",
    query: "",
  };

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

  function addIncident(analysis, origin) {
    const id = `live-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const incident = {
      id,
      analysis,
      received: new Date().toISOString(),
      origin,
      label: "unknown",
    };
    state.incidents.unshift(incident);
    state.incidents.sort((a, b) => b.analysis.score - a.analysis.score);
    state.selectedId = id;
    renderAll();
    return incident;
  }

  // ---------------------------------------------------------------- filtering
  function visibleIncidents() {
    const q = state.query.trim().toLowerCase();
    return state.incidents.filter((incident) => {
      const a = incident.analysis;
      const status = statusOf(incident.id).status;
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
    const rows = visibleIncidents();
    const body = $("#queueBody");
    body.innerHTML = rows.map((incident) => {
      const a = incident.analysis;
      const email = a.email || {};
      const selected = incident.id === state.selectedId ? " sel" : "";
      const origin = incident.origin === "live" ? '<span class="tag">live</span>' : "";
      return `<tr data-id="${incident.id}" class="${selected.trim()}">
        <td><span class="score">${a.score}</span></td>
        <td><span class="stamp ${a.verdict}">${a.verdict}</span></td>
        <td>
          <div class="subj">${esc(email.subject || "(no subject)")}</div>
          <div class="meta">${esc(email.from_address || "-")} ${origin}</div>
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

  function renderDetail() {
    const incident = state.incidents.find((i) => i.id === state.selectedId);
    $("#detailEmpty").hidden = !!incident;
    $("#detailContent").hidden = !incident;
    document.getElementById("queueWrap").classList.toggle("detail-open", !!incident);
    if (!incident) return;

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
      ["DKIM", dkim, `${(auth.signatures || []).length} signature(s), aligned=${auth.dkim_aligned === null ? "n/a" : auth.dkim_aligned}`],
      ["DMARC", dmarc, auth.dmarc && auth.dmarc.detail ? auth.dmarc.detail : "no action recorded"],
      ["Composite", auth.compauth || "none", "Outlook compauth"],
    ].map(([mech, result, note]) => `<div class="authrow"><span class="mech">${mech}</span>${authPill(result)}<span class="meta">${esc(note)}</span></div>`).join("");

    const findings = (a.findings || []).slice(0, 14);
    $("#dFindings").innerHTML = findings.length
      ? findings.map((f) => `<div class="finding"><span class="w">${f.contribution >= 0 ? "+" : ""}${Number(f.contribution || 0).toFixed(2)}</span><span class="cat">${esc(f.category)}</span><span>${esc(f.note)}</span></div>`).join("")
      : '<div class="meta">No positive findings.</div>';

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
      `- Engine: PhishScope ${a.tool ? a.tool.version : "1.0.0"} (${a.score_detail ? a.score_detail.model : "fitted"} model)`,
      `- Status: ${status.status}${status.assignee ? ` / ${status.assignee}` : ""}`,
      status.reason ? `- False-positive reason: ${status.reason}` : "",
      "",
      "## Message",
      "",
      `| Field | Value |`,
      `| --- | --- |`,
      `| From | ${email.from_display || ""} <${email.from_address || ""}> |`,
      `| Reply-To | ${(email.reply_to || []).join(", ") || "-"} |`,
      `| Return-Path | ${email.return_path || "-"} |`,
      `| Subject | ${email.subject || "-"} |`,
      `| Date | ${email.date || "-"} |`,
      `| Message-ID | ${email.message_id || "-"} |`,
      "",
      "## Authentication",
      "",
      `- SPF: ${auth.spf ? auth.spf.result : "none"}`,
      `- DKIM: ${(auth.dkim || []).length ? (auth.dkim.some((d) => d.result === "pass") ? "pass" : auth.dkim[0].result) : "none"} (${(auth.signatures || []).length} signatures)`,
      `- DMARC: ${auth.dmarc ? auth.dmarc.result : "none"}`,
      "",
      "## Evidence",
      "",
      ...(a.findings || []).map((f) => `- ${f.contribution >= 0 ? "+" : ""}${Number(f.contribution || 0).toFixed(2)} [${f.category}] ${f.note}`),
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
    if (name === "queue") renderAll();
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

  async function boot() {
    loadStore();
    bind();
    await loadReplay();
    renderAll();
    if (state.incidents.length) selectIncident(state.incidents[0].id);
    document.dispatchEvent(new CustomEvent("phishscope:ready"));
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
