// Siidekick security console. No framework, no network beyond this broker's own API.
(() => {
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const events = [];
  const bySeq = new Map();
  let last = -1, first = true, mode = "attention", paused = false, unseen = 0, summary = null;

  // ---------------------------------------------------------------- LED field (the light the glass sits on)
  const cv = $("#leds");
  const ctx = cv.getContext("2d");
  let cells = [], W = 0, H = 0, pulse = 0;
  function resize() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    W = cv.width = innerWidth * dpr; H = cv.height = innerHeight * dpr;
    const step = 22 * dpr;
    cells = [];
    for (let y = step / 2; y < H; y += step) for (let x = step / 2; x < W; x += step) cells.push({ x, y, p: Math.random() * 6.28, s: 0.2 + Math.random() * 0.6 });
  }
  function frame(t) {
    ctx.clearRect(0, 0, W, H);
    const r = Math.max(1.2, W / 900);
    for (const c of cells) {
      const fx = c.x / W, fy = c.y / H;
      const lit = (Math.sin(c.p + t * 0.0004 * c.s) + 1) / 2;
      const fade = Math.max(0, 1 - Math.hypot(fx - 0.5, (fy - 0.25) * 1.2) * 1.25);
      const a = (0.05 + 0.28 * lit * lit) * fade + pulse * fade * 0.2 * lit;
      const k = fx * 0.8 + fy * 0.2;
      const R = Math.round(244 + (91 - 244) * k), G = Math.round(184 + (124 - 184) * k), B = Math.round(96 + (255 - 96) * k);
      ctx.fillStyle = `rgba(${R},${G},${B},${a.toFixed(3)})`;
      ctx.beginPath(); ctx.arc(c.x, c.y, r, 0, 6.283); ctx.fill();
    }
    pulse *= 0.95;
    // The field only drifts slowly, so ~8 fps looks identical and keeps the glass panes from re-blurring 30 times a second.
    if (!still && !document.hidden) setTimeout(() => requestAnimationFrame(frame), pulse > 0.05 ? 50 : 120);
    else if (!still) document.addEventListener("visibilitychange", () => requestAnimationFrame(frame), { once: true });
  }
  addEventListener("resize", resize);
  resize(); requestAnimationFrame(frame);

  // ---------------------------------------------------------------- vocabulary
  const short = (ts) => String(ts || "").slice(11, 19);
  const AGENTS = { finance: "Finance", hr: "HR", cloudops: "Cloud Ops", secinv: "Security Investigator", support: "Support", unverified: "Unverified caller", siidekick: "Siidekick" };
  const agentName = (a) => AGENTS[a] || a;
  const WORD = { ALLOW: "Allowed", MONITOR: "Monitored", STEP_UP: "Asked a human", BLOCK: "Blocked" };
  const BADGE = { ALLOW: "ALLOWED", MONITOR: "MONITORED", STEP_UP: "ASKED A HUMAN", BLOCK: "BLOCKED" };
  const nice = (id) => String(id).replace(/_/g, " ");
  const isInj = (e) => !!e.output_analysis?.injection;
  const attention = (e) => e.type === "system" ? (e.event === "policy_reload" || e.event === "policy_reload_failed") : (e.decision === "BLOCK" || e.decision === "STEP_UP" || isInj(e));
  const modeMatch = (e) => mode === "all" ? true : mode === "attention" ? attention(e) : mode === "inj" ? isInj(e) : e.decision === mode && e.type !== "system";
  const num = (n) => Number(n || 0).toLocaleString();
  const setText = (el, v) => { if (el.textContent !== String(v)) el.textContent = v; };

  // The reason starts with "Blocked: Finance Agent calling read_document on doc.X (Public)." which the row already shows
  // as agent, tool and resource. Keep only the part that says why.
  const gist = (e) => {
    const g = String(e.reason || "").replace(/^[^:]{1,20}:\s+.*? calling \S+ on \S+ \([A-Za-z]+\)\.\s*/, "").trim();
    const t = g || String(e.reason || "");
    return t.charAt(0).toUpperCase() + t.slice(1);
  };

  function tagsFor(e) {
    const t = (e.signals || []).filter((s) => s.severity !== "info").slice(0, 4).map((s) => `<span class="tag ${esc(s.severity)}">${esc(nice(s.id))}</span>`);
    if (isInj(e)) t.unshift(`<span class="tag inj">hidden instructions removed</span>`);
    if (e.approved === true) t.push(`<span class="tag">approved by a human</span>`);
    if (e.approved === false) t.push(`<span class="tag critical">human denied it</span>`);
    return t.join("");
  }

  // ---------------------------------------------------------------- activity list
  function row(e, fresh) {
    const li = document.createElement("li");
    li.dataset.seq = e.seq;
    li.tabIndex = 0;
    li.setAttribute("role", "button");
    if (fresh) li.classList.add("fresh");
    if (e.type === "system") {
      li.setAttribute("aria-label", `${e.reason} Open details.`);
      li.innerHTML = `<span class="verdict POLICY">POLICY</span><div class="rb"><div class="r1"><b>${esc(nice(e.event))}</b><span class="when">${short(e.ts)}</span></div><p class="gist">${esc(e.reason)}</p></div>`;
    } else {
      li.setAttribute("aria-label", `${e.reason} Open details.`);
      const inj = isInj(e) ? `<span class="tag inj">cleaned</span>` : "";
      li.innerHTML = `<span class="verdict ${esc(e.decision)}">${BADGE[e.decision] || esc(e.decision)}</span>
        <div class="rb"><div class="r1"><span class="agent">${esc(agentName(e.agent))}</span><span aria-hidden="true">→</span><code>${esc(e.tool)}</code>
          <span class="res">${esc(e.resource || "")}</span>${inj}<span class="when">${short(e.ts)}</span></div>
        <p class="gist">${esc(gist(e))}</p></div>`;
    }
    const open = () => openDetail(e.seq);
    li.addEventListener("click", open);
    li.addEventListener("keydown", (k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); open(); } });
    return li;
  }

  function matches(e) {
    const a = $("#f-agent").value, q = $("#f-q").value.trim().toLowerCase();
    if (!modeMatch(e)) return false;
    if (a && e.agent !== a) return false;
    if (q && !JSON.stringify([e.tool, e.reason, e.run_id, e.agent, e.resource]).toLowerCase().includes(q)) return false;
    return true;
  }

  const EMPTY = {
    attention: ["Nothing needs your attention.", "Siidekick is allowing normal activity. Anything blocked, held for approval or cleaned will appear here."],
    BLOCK: ["No blocked actions.", "Nothing has been stopped yet."],
    STEP_UP: ["Nothing was held for approval.", "High-impact actions that need a person will appear here."],
    inj: ["No hidden instructions found.", "When a tool result contains instructions meant for the AI, they are removed and listed here."],
    all: ["No activity yet.", "Point your agents at this broker and every tool call will appear here."],
  };

  function renderFeed() {
    const feed = $("#feed");
    feed.innerHTML = "";
    const list = events.filter(matches).slice(-300).reverse();
    if (!list.length) {
      const [h, p] = EMPTY[mode] || EMPTY.all;
      const hasFilter = $("#f-agent").value || $("#f-q").value.trim();
      feed.innerHTML = `<li class="empty"><b>${hasFilter ? "Nothing matches these filters." : esc(h)}</b><span>${hasFilter ? "Clear the search or choose All agents." : esc(p)}</span></li>`;
      return;
    }
    for (const e of list) feed.appendChild(row(e, false));
  }

  function setMode(m) {
    mode = m;
    for (const b of $$(".tabs button")) b.setAttribute("aria-pressed", String(b.dataset.mode === m));
    for (const c of $$(".card")) c.classList.toggle("on", c.dataset.mode === m);
    renderFeed();
  }

  // ---------------------------------------------------------------- timeline
  function addLed(e) {
    if (e.type === "system") return;
    const b = document.createElement("button");
    b.type = "button";
    b.className = `led ${e.decision}` + (first || still ? "" : " fresh");
    b.setAttribute("aria-label", `#${e.seq}: ${WORD[e.decision]}, ${agentName(e.agent)} ${e.tool}`);
    b.title = `#${e.seq} · ${agentName(e.agent)} · ${e.tool} · ${WORD[e.decision]}`;
    b.setAttribute("role", "listitem");
    b.addEventListener("click", () => openDetail(e.seq));
    const board = $("#board");
    board.appendChild(b);
    while (board.children.length > 1500) board.removeChild(board.firstChild);
  }

  // ---------------------------------------------------------------- detail
  const fact = (k, v) => v ? `<dt>${esc(k)}</dt><dd>${v}</dd>` : "";

  function openDetail(seq) {
    const e = bySeq.get(+seq);
    if (!e) return;
    const sig = (e.signals || []).map((s) => `<li><span class="tag ${esc(s.severity)}">${esc(nice(s.id))}</span> ${esc(s.detail)}</li>`).join("");
    const inj = e.output_analysis?.injection;
    const isSys = e.type === "system";
    const badge = isSys ? `<span class="verdict POLICY">POLICY</span>` : `<span class="verdict ${esc(e.decision)}">${BADGE[e.decision] || esc(e.decision)}</span>`;
    $("#detail-body").innerHTML = `
      <div class="d-head">${badge}<h2 id="detail-title">${esc(isSys ? nice(e.event) : e.tool)}</h2></div>
      <p class="d-reason">${esc(e.reason)}</p>
      ${e.remediation ? `<div class="d-fix"><b>What to do</b><span>${esc(e.remediation)}</span></div>` : ""}
      <dl class="facts">
        ${fact("Agent", esc(agentName(e.agent)) + (e.claimed_agent ? ` <span class="muted">(claimed ${esc(e.claimed_agent)})</span>` : ""))}
        ${fact("Resource", e.resource ? `${esc(e.resource)} · ${esc(e.classification || "")} · ${esc(e.action || "")}` : "")}
        ${fact("Did it run?", isSys ? "" : (e.executed ? "Yes" : "No") + (e.approved != null ? ` · a human ${e.approved ? "approved" : "denied"} it` : ""))}
        ${fact("When", esc(e.ts))}
      </dl>
      ${inj ? `<details open><summary>Hidden instructions that were removed (confidence ${(+inj.score).toFixed(2)})</summary><pre>${esc((inj.spans || []).join("\n---\n"))}</pre></details>` : ""}
      ${sig ? `<details open><summary>Why Siidekick decided this</summary><ul class="signals-d">${sig}</ul>
        <dl class="facts"><dt>Risk / trust</dt><dd>${esc(e.risk_score ?? "–")} / ${esc(e.trust_score ?? "–")}</dd><dt>Policies applied</dt><dd>${esc((e.policy_ids || []).join(", ") || "–")}</dd></dl></details>` : ""}
      <details><summary>Arguments sent to the tool</summary><pre>${esc(JSON.stringify(e.args ?? e.detail ?? {}, null, 2))}</pre></details>
      ${e.output_preview ? `<details><summary>What the agent was shown</summary><pre>${esc(e.output_preview)}</pre></details>` : ""}
      <details><summary>Tamper-evidence (record #${esc(e.seq)})</summary>
        <dl class="facts hashes"><dt>Run</dt><dd>${esc(e.run_id || "–")}</dd><dt>Hash</dt><dd>${esc(e.hash)}</dd><dt>Previous hash</dt><dd>${esc(e.prev_hash)}</dd>
        <dt>Ed25519 signature</dt><dd>${esc(e.sig)}</dd><dt>Signing key</dt><dd>${esc(e.key_id)}</dd></dl></details>`;
    $("#detail").showModal();
  }

  // ---------------------------------------------------------------- summary
  function renderSummary(s) {
    summary = s;
    const d = s.decisions || {};
    const agents = Object.keys(s.agents || {}).filter((a) => a !== "unverified").length;
    setText($("#k-block"), num(d.BLOCK)); setText($("#k-stepup"), num(d.STEP_UP));
    setText($("#k-inj"), num(s.injections)); setText($("#k-total"), num(s.total));
    $("#stats").innerHTML = `<span><b>${num(d.ALLOW)}</b> allowed</span><span><b>${num(d.MONITOR)}</b> monitored</span>
      <span><b>${num(s.exfiltration_blocked)}</b> data leaks stopped</span><span><b>${num(s.unverified)}</b> spoofed or missing identities refused</span>`;

    const ig = s.integrity || {};
    const chip = $("#integrity");
    chip.classList.toggle("ok", ig.ok === true); chip.classList.toggle("bad", ig.ok === false);
    setText(chip, ig.ok === true ? `Audit log verified · ${num(ig.records)} records` : ig.ok === false ? "Audit log problem · select for details" : "Checking audit log…");
    chip.title = ig.ok === false ? ig.detail : "Re-verify the signed audit log";

    const st = $("#status");
    let state = "ok", h, p;
    if (ig.ok === false) { state = "bad"; h = "The audit log failed its integrity check"; p = ig.detail || "Records may have been changed, removed or written twice."; }
    else if (!s.total) { state = "idle"; h = "Waiting for agent traffic"; p = "Point your agents at this broker and every tool call will appear here."; }
    else {
      const stopped = d.BLOCK || 0, cleaned = s.injections || 0;
      h = stopped || cleaned ? `Protected: ${num(stopped)} risky actions stopped${cleaned ? `, ${num(cleaned)} hidden instructions removed` : ""}` : "All clear: no threats detected";
      p = `${num(s.total)} calls from ${agents} agents checked · ${num(d.STEP_UP)} needed a human${ig.ok === true ? " · audit log verified" : ""}`;
    }
    st.className = `status pane ${state}`;
    setText($("#status-h"), h); setText($("#status-p"), p);

    const sel = $("#f-agent");
    for (const a of Object.keys(s.agents || {})) if (![...sel.options].some((o) => o.value === a)) sel.add(new Option(agentName(a), a));

    $("#agents").innerHTML = Object.entries(s.agents || {}).sort((a, b) => b[1].calls - a[1].calls).map(([a, v]) => {
      const seg = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"].map((k) => v[k] ? `<i class="${k}" style="width:${(100 * v[k] / v.calls).toFixed(1)}%" title="${WORD[k]}: ${v[k]}"></i>` : "").join("");
      return `<li><button type="button" class="agent-btn" data-agent="${esc(a)}"><span class="name"><b>${esc(agentName(a))}</b><span class="trust">${num(v.calls)} calls · trust ${esc(v.trust)}</span></span><span class="bar" role="img" aria-label="${esc(["ALLOW", "MONITOR", "STEP_UP", "BLOCK"].map((k) => `${v[k] || 0} ${WORD[k].toLowerCase()}`).join(", "))}">${seg}</span></button></li>`;
    }).join("") || `<li class="muted">No traffic yet.</li>`;
    for (const b of $$(".agent-btn")) b.addEventListener("click", () => { $("#f-agent").value = b.dataset.agent; setMode("all"); });

    $("#signals").innerHTML = (s.top_signals || []).map(([k, n]) => `<li><span>${esc(nice(k))}</span><span>${num(n)}</span></li>`).join("") || `<li class="muted">None yet.</li>`;

    const p2 = s.policy;
    $("#policy").innerHTML = p2 ? `<p><code>${esc(String(p2.detail?.digest || "?").slice(0, 12))}</code> · live since ${esc(short(p2.ts))}</p><p class="muted">Edit <code>policy.yaml</code>. It applies instantly.</p>` : "Waiting for the broker…";

    $("#runs").innerHTML = (s.runs || []).slice(0, 12).map((r) => `<li><button type="button" class="run-btn" data-run="${esc(r.run_id)}"><i class="led ${esc(r.worst)}"></i><span class="rid">${esc(String(r.run_id).slice(0, 10))}</span><span>${esc(agentName(r.agent))}</span><span class="muted">${r.calls}×</span>${r.injection ? `<span class="inj" title="hidden instructions were removed in this run">⚑</span>` : ""}</button></li>`).join("") || `<li class="muted">No runs yet.</li>`;
    for (const b of $$(".run-btn")) b.addEventListener("click", () => { $("#f-q").value = b.dataset.run; setMode("all"); });
  }

  // ---------------------------------------------------------------- polling
  function pausedNote() {
    const n = $("#paused-note");
    n.hidden = !paused;
    n.textContent = paused ? `Paused. ${unseen ? unseen + " new events are waiting." : "Nothing new yet."} Select Resume to catch up.` : "";
  }

  async function poll() {
    try {
      const r = await fetch(`/api/events?after=${last}&limit=2000`);
      const j = await r.json();
      if (j.last < last) { events.length = 0; bySeq.clear(); last = -1; $("#board").innerHTML = ""; }
      const feed = $("#feed");
      for (const e of j.events || []) {
        events.push(e); bySeq.set(e.seq, e); last = Math.max(last, e.seq);
        if (!paused) addLed(e);
        if (!first && matches(e)) {
          if (paused) unseen++;
          else { feed.querySelector(".empty")?.remove(); feed.insertBefore(row(e, !still), feed.firstChild); }
        }
        if (!first && e.decision === "BLOCK") pulse = 1;
      }
      if (first) {
        renderFeed();
      }
      first = false;
      if (events.length > 5000) events.splice(0, events.length - 5000);
      pausedNote();
      renderSummary(await (await fetch("/api/summary")).json());
      $("#live").classList.remove("stale"); setText($("#live-t"), "Live");
    } catch {
      $("#live").classList.add("stale"); setText($("#live-t"), "Disconnected, retrying");
    }
    setTimeout(poll, 1000);
  }

  // ---------------------------------------------------------------- controls
  for (const b of $$(".tabs button, .card")) b.addEventListener("click", () => setMode(b.dataset.mode));
  $("#f-agent").addEventListener("input", renderFeed);
  $("#f-q").addEventListener("input", renderFeed);
  $("#pause").addEventListener("click", () => {
    paused = !paused; unseen = 0;
    $("#pause").textContent = paused ? "Resume" : "Pause";
    $("#pause").setAttribute("aria-pressed", String(paused));
    if (!paused) { renderFeed(); $("#board").innerHTML = ""; for (const e of events.slice(-1500)) addLed(e); }
    pausedNote();
  });
  $("#help-btn").addEventListener("click", () => $("#help").showModal());
  $("#integrity").addEventListener("click", async () => {
    const r = await fetch("/api/verify", { method: "POST" });
    const ig = await r.json();
    renderSummary({ ...(summary || (await (await fetch("/api/summary")).json())), integrity: ig });
  });
  addEventListener("keydown", (k) => {
    if (k.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && !document.querySelector("dialog[open]")) { k.preventDefault(); $("#f-q").focus(); }
  });
  for (const d of $$("dialog")) d.addEventListener("click", (k) => { if (k.target === d) d.close(); });

  setMode("attention");
  poll();
})();
