/* ==========================================================================
   CapstoneVPN gateway dashboard (read-only). Polls dashboard.py's JSON API:
     /api/status  every 1 s  (status.json + staleness)
     /api/events  every 2 s  (tail of security.jsonl)
     /api/ml      every 10 s (Manya's outputs, when they exist)
   Honest data only: unknown -> em dash; a server that stopped updating is shown
   as "not updating", never as live.
   ========================================================================== */
(function () {
  "use strict";
  const { fmt, Tween, TimeChart } = window.UI;
  const $ = (id) => document.getElementById(id);
  const SNAP = new URLSearchParams(location.search).has("shot");
  if (SNAP) window.__motionSnap = true;
  document.body.classList.add("no-anim");

  const kBpsToBps = (k) => (fmt.isNum(k) ? k * 1024 : null);           // status.json kBps = KiB/s
  const mbps = (Bps) => (fmt.isNum(Bps) ? (Bps * 8) / 1e6 : null);
  const fmtMbps = (v) => (!fmt.isNum(v) ? fmt.DASH : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
  const ago = (s) => (!fmt.isNum(s) ? fmt.DASH : s < 1 ? "just now" : `${fmt.duration(s)} ago`);
  const esc = (t) => String(t).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  const blob = new Blob($("heroBlob"));
  const readout = new RollNumber($("mbps")); readout.set(fmt.DASH);
  const chart = new TimeChart($("tpChart"), {
    series: [
      { key: "rx", label: "From clients", color: "--rx", fill: "--rx-fill" },
      { key: "tx", label: "To clients", color: "--tx", fill: "--tx-fill" },
    ],
    window: 120, gridLines: 3, growWindow: true,
    yFormat: (v) => fmt.rateStr(v), axisFormat: (v) => fmt.rateAxis(v),
  });
  const topo = new Topology($("topology"), {
    nodes: [
      { label: "VPN clients", sub: "10.8.0.0/24", icon: "laptop" },
      { label: "Pi gateway", sub: "10.8.0.1", icon: "pi" },
      { label: "Internet", sub: "eth0 NAT", icon: "globe" },
    ],
    tunnelLabel: "ChaCha20-Poly1305 · UDP 5555",
  });

  // ------------------------------------------------------------ status
  let lastPeersActive = null;
  function renderStatus(j) {
    const s = j.status;
    const fixture = j.source === "fixture";
    $("fixtureStrip").hidden = !fixture;
    document.body.dataset.source = fixture ? "fixture" : "live";
    const health = !s ? "down" : j.stale ? "stale" : "live";
    document.body.dataset.health = health;
    $("liveText").textContent = fixture ? "Fixture" : health === "live" ? "Live" : health === "stale" ? "Not updating" : "No status";
    $("liveChip").className = `chip ${fixture ? "is-warn" : health === "live" ? "is-ok" : "is-critical"}`;
    $("updatedChip").textContent = fixture ? `snapshot ${fmt.time(s?.timestamp)}`
      : s ? `updated ${ago(j.age_s)}` : fmt.text(j.error);

    const fresh = !!s && !j.stale;                   // only fresh data counts as "now"
    const tun = s?.tunnel || {};
    const clients = s?.clients || [];
    const active = clients.filter((c) => c.active).length;
    const tp = fresh ? s.throughput || {} : {};
    const rx = kBpsToBps(tp.rx_kBps), tx = kBpsToBps(tp.tx_kBps);
    const total = fmt.isNum(rx) && fmt.isNum(tx) ? mbps(rx + tx) : null;
    const flowing = fresh && tun.up && active > 0;
    document.body.dataset.flow = flowing ? "on" : "off";

    // hero
    $("heroLabel").textContent = fixture ? "Gateway · fixture" : "Gateway";
    $("heroTitle").textContent = !s ? "No status from the server" : j.stale ? "Server not updating"
      : tun.up ? (active ? `Tunnel up · ${active} peer${active > 1 ? "s" : ""} connected` : "Tunnel up · waiting for peers")
      : "Tunnel down";
    Tween.set($("hsPeers"), s ? active : null, (v) => `${Math.round(v)}/${clients.length}`);
    $("hsUptime").textContent = s ? fmt.duration(s.uptime_s) : fmt.DASH;
    $("hsUptime").classList.toggle("is-unknown", !s);
    const pps = fresh && fmt.isNum(tp.rx_pps) && fmt.isNum(tp.tx_pps) ? tp.rx_pps + tp.tx_pps : null;
    Tween.set($("hsPps"), pps, (v) => fmt.int(v));
    readout.set(flowing ? fmtMbps(total) : fmt.DASH);
    blob.set({ mode: !s || j.stale ? "error" : flowing ? "live" : "idle",
               energy: fmt.isNum(total) ? Math.log10(1 + total) / Math.log10(1 + 40) : 0 });
    if (lastPeersActive !== null && active > lastPeersActive) blob.pulse();
    lastPeersActive = active;

    const facts = [];
    if (s) {
      facts.push([tun.up ? "ok" : "bad", tun.up ? "Tunnel up" : "Tunnel down"]);
      facts.push(["", `<b>${esc(fmt.text(tun.interface))}</b> <span class="mono">${esc(fmt.text(tun.address))}</span>`]);
      facts.push(["", `listen <span class="mono">${esc(fmt.text(tun.listen))}</span>`]);
      facts.push(["", `MTU <b>${esc(fmt.text(tun.mtu))}</b>`]);
      facts.push(["", `firewall <b>${esc(fmt.text(tun.firewall))}</b>`]);
      facts.push([tun.dns_forwarder ? "ok" : "", `DNS forwarder ${tun.dns_forwarder ? "on" : "off"}`]);
      facts.push(["", `server key <span class="mono">${esc(String(tun.server_public_key || "").slice(0, 10) || fmt.DASH)}</span>`]);
    }
    $("facts").innerHTML = facts.map(([c, h]) => `<span class="fact ${c}">${h}</span>`).join("");

    // throughput
    $("rxRate").textContent = fmtMbps(mbps(rx)); $("rxRate").classList.toggle("is-unknown", !fmt.isNum(rx));
    $("txRate").textContent = fmtMbps(mbps(tx)); $("txRate").classList.toggle("is-unknown", !fmt.isNum(tx));
    $("rxTot").textContent = fmt.bytes(s?.totals?.rx_bytes);
    $("txTot").textContent = fmt.bytes(s?.totals?.tx_bytes);
    chart.push(fixture && s ? Date.now() / 1000 : j.now, { rx, tx });

    topo.update({
      state: !s || j.stale ? "error" : flowing ? "connected" : tun.up ? "disconnected" : "error",
      fwdPps: fresh ? tp.rx_pps : null, revPps: fresh ? tp.tx_pps : null,
      wan: { active: false, label: "NAT (full tunnel)" },
    });

    renderClients(clients, s?.timestamp, fresh);
    renderCounters(s);
    if (document.body.classList.contains("no-anim") && !SNAP) requestAnimationFrame(() => requestAnimationFrame(() => document.body.classList.remove("no-anim")));
  }

  function renderClients(clients, ref, fresh) {
    $("peerCount").textContent = `${clients.length} in peers.json`;
    const box = $("clients");
    if (!clients.length) { box.innerHTML = '<div class="awaiting"><strong>No peers</strong><span>Add one with peers.py add.</span></div>'; return; }
    box.innerHTML = clients.map((c) => {
      const sess = c.session, rp = sess?.replay || {};
      const isActive = fresh && c.active;
      return `<div class="client">
        <div class="client-top"><span class="icon-bubble"><svg><use href="#i-laptop"/></svg></span>
          <div><div class="client-name">${esc(c.name)}</div>
          <div class="client-sub mono">${esc(fmt.text(c.tunnel_ip))} · key ${esc(fmt.text(c.key))}</div></div>
          <span class="chip ${isActive ? "is-ok" : ""}"><span class="dot"></span>${isActive ? "Active" : "Idle"}</span></div>
        <div class="client-grid">
          <div><b>${fmt.int(c.handshakes)}</b><span>handshakes</span></div>
          <div><b>${sess ? fmt.duration(sess.age_s) : fmt.DASH}</b><span>session age</span></div>
          <div><b>${fmt.isNum(c.last_seen) && fmt.isNum(ref) ? ago(ref - c.last_seen) : fmt.DASH}</b><span>last seen</span></div>
          <div><b>${fmt.int(rp.accepted)}</b><span>accepted (session)</span></div>
          <div><b>${fmt.int(rp.replay_duplicates)}</b><span>replays dropped</span></div>
          <div><b>${fmt.int(rp.replay_too_old)}</b><span>too old</span></div>
          <div><b>${fmt.bytes(c.rx_bytes)}</b><span>from peer</span></div>
          <div><b>${fmt.bytes(c.tx_bytes)}</b><span>to peer</span></div>
          <div><b class="mono" style="font-size:12px">${esc(fmt.text(c.endpoint))}</b><span>endpoint</span></div>
        </div></div>`;
    }).join("");
  }

  function renderCounters(s) {
    // vpn_server's `drops` dict mixes real drops with normal protocol events; split them
    const d = s?.drops || {};
    const PROTOCOL = new Set(["handshake_responses", "keepalives", "cookie_sent"]);
    const LABEL = { handshake_responses: "handshake responses sent", keepalives: "keepalives", cookie_sent: "cookie replies sent (under load)" };
    const tile = (k) => `<div class="drop ${d[k] ? "" : "zero"}"><b>${fmt.int(d[k])}</b><span>${esc(LABEL[k] || k.replace(/_/g, " "))}</span></div>`;
    const dropped = Object.keys(d).filter((k) => !PROTOCOL.has(k)).sort();
    const proto = Object.keys(d).filter((k) => PROTOCOL.has(k)).sort();
    $("drops").innerHTML = s ? (dropped.length ? dropped.map(tile).join("") : `<div class="drop zero"><b>0</b><span>nothing dropped</span></div>`)
                             : `<div class="drop zero"><b>${fmt.DASH}</b><span>no status</span></div>`;
    $("protoEvents").innerHTML = s ? (proto.length ? proto.map(tile).join("") : `<div class="drop zero"><b>0</b><span>none yet</span></div>`)
                                   : `<div class="drop zero"><b>${fmt.DASH}</b><span>no status</span></div>`;
    const t = s?.telemetry || {};
    const rows = [["Records produced", fmt.int(t.records_produced)], ["Raw queue", fmt.int(t.raw_queue_depth)],
                  ["Raw dropped", fmt.int(t.raw_dropped)], ["ML queue depth", fmt.int(t.ml_queue_depth)],
                  ["ML queue dropped", fmt.int(t.ml_queue_dropped)]];
    $("telemetry").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd class="num">${v}</dd>`).join("") +
      `<dt></dt><dd class="muted small" style="white-space:normal">ML drops are expected while ml_worker.py is not running.</dd>`;
  }

  // ------------------------------------------------------------ events
  const NAMES = {
    server_started: "Server started", server_stopped: "Server stopped",
    session_established: "Session established", session_expired: "Session expired",
    peer_added: "Peer added", peer_revoked: "Peer revoked", peer_roamed: "Peer changed address",
    handshake_rejected: "Handshake rejected", cookie_challenge: "Cookie challenge (under load)",
    rate_limited: "Rate limited", auth_failed: "Authentication failed", replay_dropped: "Replay dropped",
    spoofed_source: "Spoofed source dropped", unknown_session: "Unknown session",
    expired_session: "Expired session", malformed: "Malformed packet", suppressed: "Repeated events suppressed",
  };
  let lastEvKey = "";
  function renderEvents(j) {
    const evs = (j.events || []).slice().reverse();
    const key = evs.length ? `${evs.length}:${evs[0].ts}` : "0";
    $("eventsEmpty").hidden = evs.length > 0;
    const counts = { info: 0, warning: 0, alert: 0 };
    evs.forEach((e) => { if (e.severity in counts) counts[e.severity]++; });
    $("sevCounts").innerHTML = [["info", "", "info"], ["warning", "is-warn", "warning"], ["alert", "is-critical", "alert"]]
      .map(([k, cls, label]) => `<span class="chip ${cls}"><span class="dot"></span>${counts[k]} ${label}</span>`).join("");
    if (key === lastEvKey) return;
    const prevTop = $("timeline").firstElementChild?.dataset.key;
    lastEvKey = key;
    $("timeline").innerHTML = evs.map((e) => {
      const sev = ["info", "warning", "alert"].includes(e.severity) ? e.severity : "warning";
      const icon = sev === "info" ? "#i-info" : "#i-alert";
      const detail = ["peer", "src", "reason", "inner_src", "peers"].filter((k) => e[k] !== undefined && e[k] !== null)
        .map((k) => `${k.replace("_", " ")} ${e[k]}`).join(" · ");
      return `<li data-key="${esc(e.ts + e.event)}"><span class="sev ${sev}"><svg><use href="${icon}"/></svg></span>
        <div><div class="ev-title">${esc(NAMES[e.event] || e.event)}${e.rekey ? '<span class="tag">rekey</span>' : ""}</div>
        <div class="ev-detail">${esc(detail)}</div></div><time>${fmt.time(e.ts)}</time></li>`;
    }).join("");
    const fresh = [];
    for (const li of $("timeline").children) { if (prevTop && li.dataset.key === prevTop) break; fresh.push(li); }
    if (prevTop) Motion.stagger(fresh, { y: -8, step: 40 });
  }

  // ------------------------------------------------------------ ML (Manya's outputs)
  function renderML(j) {
    $("mlChip").className = `chip ${j.available ? "is-ok" : ""}`;
    $("mlChip").textContent = j.available ? "Model online" : "Awaiting model";
    if (!j.available) return;
    const m = j.metrics || {};
    const pick = ["accuracy", "precision", "recall", "f1"].filter((k) => fmt.isNum(m[k]));
    let html = pick.length ? `<div class="metrics">${pick.map((k) => `<div class="metric"><b>${(m[k] * (m[k] <= 1 ? 100 : 1)).toFixed(1)}${m[k] <= 1 ? "%" : ""}</b><span>${k}</span></div>`).join("")}</div>` : "";
    if (j.confusion_matrix) html += `<img src="/api/ml/confusion_matrix.png?t=${Math.floor(Date.now() / 60000)}" alt="Confusion matrix">`;
    const alerts = (j.alerts || []).slice(-8).reverse();
    if (alerts.length) html += `<ul class="alerts">${alerts.map((a) => `<li><span>${esc(a.label === 1 ? "Anomaly" : a.label === 0 ? "Normal" : fmt.text(a.label))}${fmt.isNum(a.score) ? ` · ${a.score.toFixed(2)}` : ""}</span><time class="mono">${fmt.time(a.ts)}</time></li>`).join("")}</ul>`;
    $("mlBody").innerHTML = html || '<div class="awaiting"><strong>Model outputs found</strong><span>No metrics or alerts to show yet.</span></div>';
  }

  // ------------------------------------------------------------ polling
  async function get(path) {
    const r = await fetch(path, { cache: "no-store" });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }
  function loop(path, fn, ms) {
    let busy = false;
    const tick = async () => {
      if (busy) return;
      busy = true;
      try { fn(await get(path)); }
      catch (e) {
        if (path === "/api/status") renderStatus({ status: null, stale: true, error: "dashboard API unreachable", source: "live", now: Date.now() / 1000 });
      } finally { busy = false; }
    };
    tick();
    setInterval(tick, ms);
  }
  loop("/api/status", renderStatus, 1000);
  loop("/api/events?n=80", renderEvents, 2000);
  loop("/api/ml", renderML, 10000);
  Motion.stagger(document.querySelectorAll("[data-stagger]"), { from: 60, step: 60 });
})();
