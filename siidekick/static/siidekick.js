// Siidekick SOC dashboard. No framework, no network beyond this broker's own API.
(() => {
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const events = [];
  const bySeq = new Map();
  let last = -1;
  let first = true;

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
      const a = (0.05 + 0.32 * lit * lit) * fade + pulse * fade * 0.25 * lit;
      // saffron to indus across the field
      const k = fx * 0.8 + fy * 0.2;
      const R = Math.round(244 + (91 - 244) * k), G = Math.round(184 + (124 - 184) * k), B = Math.round(96 + (255 - 96) * k);
      ctx.fillStyle = `rgba(${R},${G},${B},${a.toFixed(3)})`;
      ctx.beginPath(); ctx.arc(c.x, c.y, r, 0, 6.283); ctx.fill();
    }
    pulse *= 0.95;
    if (!still) setTimeout(() => requestAnimationFrame(frame), 33); // capped at ~30 fps, like the original field
  }
  addEventListener("resize", resize);
  resize(); requestAnimationFrame(frame);

  // ---------------------------------------------------------------- rendering
  const short = (ts) => String(ts || "").slice(11, 19);
  const agentName = (a) => ({ finance: "Finance", hr: "HR", cloudops: "Cloud Ops", secinv: "Sec Investigator", support: "Support", unverified: "unverified" }[a] || a);

  function tagsFor(e) {
    const t = (e.signals || []).filter((s) => s.severity !== "info").slice(0, 5).map((s) => `<span class="tag ${esc(s.severity)}">${esc(s.id)}</span>`);
    if (e.output_analysis?.injection) t.unshift(`<span class="tag inj">injection removed ${(+e.output_analysis.injection.score).toFixed(2)}</span>`);
    if (e.approved === true) t.push(`<span class="tag">approved by human</span>`);
    if (e.approved === false) t.push(`<span class="tag critical">approval denied</span>`);
    return t.join("");
  }

  function row(e, fresh) {
    const li = document.createElement("li");
    li.dataset.seq = e.seq;
    if (fresh && !first) li.classList.add("fresh");
    if (e.type === "system") {
      li.innerHTML = `<span class="verdict MONITOR">POLICY</span><div><div class="row-top"><span class="tool">${esc(e.event)}</span><span class="meta">#${e.seq} · ${short(e.ts)}</span></div><p class="reason">${esc(e.reason)}</p></div>`;
    } else {
      li.innerHTML = `<span class="verdict ${esc(e.decision)}">${esc(e.decision.replace("_", "-"))}</span>
        <div><div class="row-top"><span class="agent">${esc(agentName(e.agent))}</span><span class="tool">${esc(e.tool)}</span>
        <span class="muted">${esc(e.resource || "")}${e.classification ? " · " + esc(e.classification) : ""}</span>
        <span class="meta">risk ${esc(e.risk_score ?? "–")} · trust ${esc(e.trust_score ?? "–")} · #${e.seq} · ${short(e.ts)}</span></div>
        <p class="reason">${esc(e.reason)}</p>
        <div class="tags">${tagsFor(e)}</div>
        ${e.remediation ? `<div class="fix">${esc(e.remediation)}</div>` : ""}</div>`;
    }
    li.addEventListener("click", () => openDetail(e.seq));
    return li;
  }

  function matches(e) {
    const d = $("#f-decision").value, a = $("#f-agent").value, q = $("#f-q").value.trim().toLowerCase();
    if (d && e.decision !== d) return false;
    if (a && e.agent !== a) return false;
    if (q && !JSON.stringify([e.tool, e.reason, e.run_id, e.agent, e.resource]).toLowerCase().includes(q)) return false;
    return true;
  }

  function renderFeed() {
    const feed = $("#feed");
    feed.innerHTML = "";
    const list = events.filter(matches).slice(-300).reverse();
    for (const e of list) feed.appendChild(row(e, false));
  }

  function addLed(e) {
    if (e.type === "system") return;
    const b = document.createElement("button");
    b.className = `led ${e.decision}` + (first ? "" : " fresh");
    b.title = `#${e.seq} ${e.agent} ${e.tool}: ${e.decision}`;
    b.setAttribute("role", "listitem");
    b.addEventListener("click", () => openDetail(e.seq));
    const board = $("#board");
    board.appendChild(b);
    while (board.children.length > 480) board.removeChild(board.firstChild);
  }

  function openDetail(seq) {
    const e = bySeq.get(+seq);
    if (!e) return;
    const sig = (e.signals || []).map((s) => `<li><span class="tag ${esc(s.severity)}">${esc(s.id)}</span> ${esc(s.detail)}</li>`).join("");
    const inj = e.output_analysis?.injection;
    $("#detail-body").innerHTML = `
      <h2><span class="verdict ${esc(e.decision)}" style="padding:5px 12px">${esc((e.decision || "").replace("_", "-"))}</span>${esc(e.tool)}</h2>
      <p class="reason">${esc(e.reason)}</p>
      ${e.remediation ? `<p class="fix">${esc(e.remediation)}</p>` : ""}
      <dl>
        <dt>Agent</dt><dd>${esc(agentName(e.agent))}${e.claimed_agent ? ` (claimed ${esc(e.claimed_agent)})` : ""}</dd>
        <dt>Resource</dt><dd>${esc(e.resource)} · ${esc(e.classification || "")} · ${esc(e.action || "")}</dd>
        <dt>Risk / trust</dt><dd>${esc(e.risk_score)} / ${esc(e.trust_score)}</dd>
        <dt>Policies applied</dt><dd>${esc((e.policy_ids || []).join(", ") || "–")}</dd>
        <dt>Executed</dt><dd>${e.executed ? "yes" : "no"}${e.approved != null ? ` · human approval: ${e.approved ? "granted" : "denied"}` : ""}</dd>
        <dt>Run</dt><dd class="hash">${esc(e.run_id || "–")}</dd>
        <dt>Seq · time</dt><dd>#${e.seq} · ${esc(e.ts)}</dd>
      </dl>
      ${sig ? `<h3>Signals</h3><ul class="signals" style="font-family:inherit">${sig}</ul>` : ""}
      ${inj ? `<h3 style="margin-top:16px">Injected instructions removed from the output (score ${(+inj.score).toFixed(2)})</h3><pre>${esc((inj.spans || []).join("\n---\n"))}</pre>` : ""}
      <h3 style="margin-top:16px">Arguments</h3><pre>${esc(JSON.stringify(e.args ?? e.detail ?? {}, null, 2))}</pre>
      ${e.output_preview ? `<h3>Output the agent saw</h3><pre>${esc(e.output_preview)}</pre>` : ""}
      <h3>Integrity</h3>
      <dl><dt>hash</dt><dd class="hash">${esc(e.hash)}</dd><dt>prev_hash</dt><dd class="hash">${esc(e.prev_hash)}</dd>
      <dt>Ed25519 sig</dt><dd class="hash">${esc(e.sig)}</dd><dt>key</dt><dd class="hash">${esc(e.key_id)}</dd></dl>`;
    $("#detail").showModal();
  }

  function renderSummary(s) {
    const d = s.decisions || {};
    $("#k-total").textContent = s.total; $("#k-allow").textContent = d.ALLOW; $("#k-monitor").textContent = d.MONITOR;
    $("#k-stepup").textContent = d.STEP_UP; $("#k-block").textContent = d.BLOCK; $("#k-inj").textContent = s.injections;
    $("#k-exfil").textContent = s.exfiltration_blocked; $("#k-unv").textContent = s.unverified;

    const ig = s.integrity || {};
    const chip = $("#integrity");
    chip.classList.toggle("ok", ig.ok === true); chip.classList.toggle("bad", ig.ok === false);
    chip.textContent = ig.ok === true ? `audit chain verified · ${ig.records} records` : ig.ok === false ? `AUDIT TAMPERED · ${ig.detail}` : "audit: checking…";
    chip.title = ig.detail || "";

    const sel = $("#f-agent");
    for (const a of Object.keys(s.agents || {})) if (![...sel.options].some((o) => o.value === a)) sel.add(new Option(agentName(a), a));

    $("#agents").innerHTML = Object.entries(s.agents || {}).sort((a, b) => b[1].calls - a[1].calls).map(([a, v]) => {
      const seg = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"].map((k) => v[k] ? `<i class="${k}" style="width:${(100 * v[k] / v.calls).toFixed(1)}%"></i>` : "").join("");
      return `<li><div class="name"><b>${esc(agentName(a))}</b><span class="trust">${v.calls} calls · last-run trust ${esc(v.trust)}</span></div><div class="bar">${seg}</div></li>`;
    }).join("") || `<li class="muted">no traffic yet</li>`;

    $("#signals").innerHTML = (s.top_signals || []).map(([k, n]) => `<li><span>${esc(k)}</span><span>${n}</span></li>`).join("") || `<li class="muted">none</li>`;

    const p = s.policy;
    $("#policy").innerHTML = p ? `Live policy <code>${esc(p.detail?.digest || "?")}</code><br>${esc(p.reason)}<br><span class="muted">${esc(short(p.ts))} · reloads apply without restart</span>` : "waiting for the broker…";

    $("#runs").innerHTML = (s.runs || []).slice(0, 14).map((r) => `<li data-run="${esc(r.run_id)}"><span class="led ${esc(r.worst)}" style="width:10px;height:10px"></span><span class="rid">${esc(String(r.run_id).slice(0, 10))}</span><span>${esc(agentName(r.agent))}</span><span class="muted">${r.calls} calls</span>${r.injection ? `<span class="inj">injection</span>` : ""}</li>`).join("");
    for (const li of document.querySelectorAll("#runs li")) li.addEventListener("click", () => { $("#f-q").value = li.dataset.run; renderFeed(); });
  }

  async function poll() {
    try {
      const r = await fetch(`/api/events?after=${last}&limit=2000`);
      const j = await r.json();
      if (j.last < last) { events.length = 0; bySeq.clear(); last = -1; $("#board").innerHTML = ""; }
      const fresh = j.events || [];
      const feed = $("#feed");
      for (const e of fresh) {
        events.push(e); bySeq.set(e.seq, e); last = Math.max(last, e.seq);
        addLed(e);
        if (!first && matches(e)) feed.insertBefore(row(e, true), feed.firstChild);
        if (!first && e.decision === "BLOCK") pulse = 1;
      }
      if (first) renderFeed();
      first = false;
      if (events.length > 5000) events.splice(0, events.length - 5000);
      const s = await (await fetch("/api/summary")).json();
      renderSummary(s);
      $("#live").classList.remove("stale");
    } catch {
      $("#live").classList.add("stale");
    }
    setTimeout(poll, 1000);
  }

  for (const id of ["#f-decision", "#f-agent", "#f-q"]) $(id).addEventListener("input", renderFeed);
  $("#integrity").addEventListener("click", async () => { const r = await fetch("/api/verify", { method: "POST" }); renderSummary({ ...(await (await fetch("/api/summary")).json()), integrity: await r.json() }); });
  poll();
})();
