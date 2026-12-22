/* Replay: plays a fixed capture of real corpus messages whose verdicts were
   precomputed by the same engine. Clearly labelled in the UI as precomputed. */
(() => {
  "use strict";

  const feed = document.getElementById("replayFeed");
  const bar = document.getElementById("replayBar");
  const countEl = document.getElementById("replayCount");
  const playBtn = document.getElementById("btnPlay");
  const speedSel = document.getElementById("speedSel");
  const resetBtn = document.getElementById("btnReset");

  const state = { index: 0, timer: null, playing: false, baseDelay: 900 };

  const esc = (v) => String(v == null ? "" : v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  function items() {
    return (window.PhishScope.replay && window.PhishScope.replay.items) || [];
  }

  function row(incident, index) {
    const a = incident.analysis;
    const email = a.email || {};
    const div = document.createElement("div");
    div.className = "row flash";
    div.innerHTML = `
      <span class="t">${String(index).padStart(3, "0")}</span>
      <span><span class="stamp ${a.verdict}">${a.verdict}</span></span>
      <span><strong>${esc(email.from_address || "-")}</strong> &middot; <span class="meta">${esc((email.subject || "").slice(0, 78))}</span></span>
      <span class="score" style="text-align:right">${a.score}/100</span>`;
    div.style.cursor = "pointer";
    div.addEventListener("click", () => {
      window.PhishScope.showView("queue");
      window.PhishScope.selectIncident(incident.id);
    });
    return div;
  }

  function updateCounters() {
    const total = items().length;
    countEl.textContent = `${state.index} / ${total}`;
    bar.style.width = total ? `${(state.index / total) * 100}%` : "0%";
  }

  function tick() {
    const all = items();
    if (state.index >= all.length) { stop(); return; }
    const incident = all[state.index];
    feed.prepend(row(incident, state.index + 1));
    state.index += 1;
    updateCounters();
    const speed = Number(speedSel.value) || 2;
    const delay = state.baseDelay / speed;
    state.timer = setTimeout(tick, delay);
  }

  function play() {
    if (state.playing) return;
    if (state.index >= items().length) reset();
    state.playing = true;
    playBtn.textContent = "Pause";
    tick();
  }

  function stop() {
    state.playing = false;
    playBtn.textContent = "Play";
    clearTimeout(state.timer);
    state.timer = null;
  }

  function reset() {
    stop();
    state.index = 0;
    feed.innerHTML = "";
    updateCounters();
  }

  function bind() {
    playBtn.addEventListener("click", () => (state.playing ? stop() : play()));
    resetBtn.addEventListener("click", reset);
    speedSel.addEventListener("change", () => {
      if (state.playing) { clearTimeout(state.timer); tick(); }
    });
    document.addEventListener("phishscope:ready", updateCounters);
    updateCounters();
  }

  document.addEventListener("DOMContentLoaded", bind);
})();
