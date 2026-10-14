/* ==========================================================================
   CapstoneVPN desktop client UI ("Sunrise").
   Talks to vpn_gui.py through six functions it exposes to pywebview (vpn_gui.expose_api):
     api.status()               -> snapshot dict (GuiController.snapshot)
     api.connect() / api.disconnect() / api.set_routing(full, ks) / api.ack_fatal()
     api.sign_in(user, password, device)   (new device: make a key, register with the Pi)
   Only when opened with ?demo does it run a clearly bannered DEMO source (design
   review). Without the VPN engine behind it (a plain browser) it never invents
   data: it says the engine isn't running and every value stays a dash.
   Honest data only: every number comes from the snapshot; unknown -> em dash.
   ========================================================================== */
(function () {
  "use strict";
  const { fmt, Tween, TimeChart } = window.UI;
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  // ?shot: render the settled end state at once (used only for design screenshots)
  const SNAP = params.has("shot");
  if (SNAP) window.__motionSnap = true;
  const REKEY_AFTER = 120;
  const SCREENS = ["home", "stats", "security", "activity"];

  // ------------------------------------------------------------ formatting
  const mbps = (Bps) => (fmt.isNum(Bps) ? (Bps * 8) / 1e6 : null);
  function fmtMbps(v) {
    if (!fmt.isNum(v)) return fmt.DASH;
    if (v >= 100) return v.toFixed(0);
    if (v >= 10) return v.toFixed(1);
    return v.toFixed(2);
  }
  const hms = (s) => {
    s = Math.max(0, Math.floor(s || 0));
    const p = (x) => String(x).padStart(2, "0");
    return `${p(Math.floor(s / 3600))}:${p(Math.floor((s % 3600) / 60))}:${p(s % 60)}`;
  };

  // ------------------------------------------------------------ components
  const blob = new Blob($("blobWrap"));
  const timer = new RollNumber($("timer")); timer.set("00:00:00");
  const readout = new RollNumber($("mbps")); readout.set(fmt.DASH);
  const tpChart = new TimeChart($("tpChart"), {
    series: [
      { key: "rx", label: "Received", color: "--rx", fill: "--rx-fill" },
      { key: "tx", label: "Sent", color: "--tx", fill: "--tx-fill" },
    ],
    window: 60, gridLines: 3, growWindow: true,
    yFormat: (v) => fmt.rateStr(v),
    axisFormat: (v) => fmt.rateAxis(v),
  });
  const topo = new Topology($("topology"), {
    nodes: [
      { label: "This PC", sub: "10.8.0.2", icon: "laptop" },
      { label: "Pi gateway", sub: "10.8.0.1", icon: "pi" },
      { label: "Internet", sub: "eth0 NAT", icon: "globe" },
    ],
    tunnelLabel: "ChaCha20-Poly1305",
  });

  // ------------------------------------------------------------ shared-element blob placement
  // The blob canvas is drawn for the Home size; on other screens it is the same
  // element, scaled into the small header slot. PAD leaves room for the glow.
  const PAD = 1.4;
  const app = $("app"), wrap = $("blobWrap");
  let blobXf = null;
  let homeSize = 262;                   // last measured Home slot size (media queries change it)
  function slotFor(screen) { return $(screen === "home" ? "slotHome" : `slot${screen[0].toUpperCase()}${screen.slice(1)}`); }
  // Layout position of `el` inside `root`. Uses offsetLeft/Top, which ignore CSS
  // transforms: a screen that is still sliding in must not shift the target
  // (getBoundingClientRect did, leaving the orb 40 px to the right over the title).
  function layoutPos(el, root) {
    let x = 0, y = 0;
    for (let n = el; n && n !== root; n = n.offsetParent) { x += n.offsetLeft; y += n.offsetTop; }
    for (let n = el.parentElement; n && n !== root; n = n.parentElement) { x -= n.scrollLeft; y -= n.scrollTop; }
    return { x, y };
  }
  function measureHome() {
    const w = $("slotHome").offsetWidth;  // 0 while Home is hidden: keep the cached size
    if (w) homeSize = w;
    return homeSize;
  }
  function blobTransformFor(screen) {
    const home = measureHome();
    const slot = slotFor(screen);
    const w = slot.offsetWidth || 54;
    const p = layoutPos(slot, app), a = app.getBoundingClientRect();   // the blob layer is viewport-fixed
    const x = a.left + p.x - ((PAD - 1) / 2) * w;
    const y = a.top + p.y - ((PAD - 1) / 2) * w;
    return `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) scale(${(w / home).toFixed(4)})`;
  }
  function sizeBlob() {
    const home = measureHome();
    wrap.style.width = wrap.style.height = `${home * PAD}px`;
    $("readout").style.inset = `${((PAD - 1) / 2) * home}px`;
  }
  let flight = null;                    // the running shared-element flight, if any
  function placeBlob(screen, animate) {
    const xf = blobTransformFor(screen);
    if (animate && blobXf && xf !== blobXf && !Motion.reduced) {
      flight = Motion.animate(wrap, [{ transform: blobXf }, { transform: xf }], { spring: "soft", fill: "none" });
    }
    wrap.style.transform = xf;
    blobXf = xf;
  }
  // Wide windows (>= 900 px) use ref2's two-phone composition: Home always on the
  // left, Stats / Security / Activity on the right. The blob then never flies.
  const wideQuery = window.matchMedia("(min-width: 900px) and (min-height: 600px)");
  let wide = false;
  const blobScreen = () => (wide ? "home" : current);
  // Re-measure everything that depends on geometry. Must run on ANY layout change:
  // a wider window only re-centres the (max-width) column without resizing it,
  // which is how the orb used to be left behind when the window was stretched.
  let reflowRaf = 0;
  function reflow() {
    if (reflowRaf) return;
    reflowRaf = requestAnimationFrame(() => {
      reflowRaf = 0;
      sizeBlob();
      placeBlob(blobScreen(), false);
      moveIndicator(false);
    });
  }
  // Self-check, once per render: if the layout moved without a resize (a hint wrapping
  // to two lines, the demo strip appearing), put the orb back on its slot.
  function keepBlobOnSlot() {
    if (flight && flight.playState === "running") return;
    const xf = blobTransformFor(blobScreen());
    if (xf !== blobXf) { wrap.style.transform = xf; blobXf = xf; }
  }
  sizeBlob();
  window.addEventListener("resize", reflow);
  const ro = new ResizeObserver(reflow);
  [document.documentElement, app, $("slotHome"), document.querySelector(".hero")].forEach((el) => el && ro.observe(el));
  document.querySelectorAll(".screen").forEach((s) => s.addEventListener("scroll", () => {
    if (s.dataset.screen === blobScreen()) placeBlob(blobScreen(), false);
  }, { passive: true }));

  // ------------------------------------------------------------ navigation
  let current = "home";
  function applyLayout() {
    wide = wideQuery.matches;
    document.body.classList.toggle("layout-wide", wide);
    if (wide && current === "home") current = "stats";       // the right-hand phone needs a screen
    for (const s of SCREENS) $(`scr-${s}`).hidden = !(s === current || (wide && s === "home"));
    document.body.dataset.screen = current;
    $("readoutIco").firstElementChild.setAttribute("href", SCREEN_ICON[current]);
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("is-active", t.dataset.go === current));
    if (current === "activity") { $("actBadge").hidden = true; seenEvents = lastEventCount; }
    reflow();
  }
  wideQuery.addEventListener("change", applyLayout);
  function moveIndicator(animate) {
    const tab = document.querySelector(`.tab[data-go="${current}"]`), ind = $("tabInd");
    const xf = `translateX(${tab.offsetLeft}px)`;
    ind.style.width = `${tab.offsetWidth}px`;
    if (animate && ind.style.transform && !Motion.reduced) {
      Motion.animate(ind, [{ transform: ind.style.transform }, { transform: xf }], { spring: "bouncy", fill: "none" });
      // squash-and-stretch while it travels (independent `scale`, composes with the translate)
      ind.animate([{ scale: "1 1" }, { scale: "1.22 0.86", offset: 0.35 }, { scale: "0.96 1.04", offset: 0.7 }, { scale: "1 1" }],
                  { duration: 460, easing: "ease-out" });
      // the chosen icon pops
      const svg = tab.querySelector("svg");
      svg.animate([{ scale: "1" }, { scale: "1.32", rotate: "-8deg", offset: 0.4 }, { scale: "1", rotate: "0deg" }],
                  { duration: 520, easing: "cubic-bezier(.34,1.56,.64,1)" });
    }
    ind.style.transform = xf;
  }
  const SCREEN_ICON = { stats: "#i-stats", security: "#i-shield", activity: "#i-activity", home: "#i-stats" };
  function go(name) {
    if (name === current || !SCREENS.includes(name)) return;
    if (wide && name === "home") return;             // Home is always on screen in the two-phone layout
    const dir = Math.sign(SCREENS.indexOf(name) - SCREENS.indexOf(current));
    const out = $(`scr-${current}`), inn = $(`scr-${name}`);
    current = name;
    $("readoutIco").firstElementChild.setAttribute("href", SCREEN_ICON[name]);
    resetMagnet(true);                               // drop any pointer parallax (and a queued frame) before the flight
    document.body.dataset.screen = name;
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("is-active", t.dataset.go === name));
    moveIndicator(true);

    // outgoing: quick fade + slide away; incoming: spring in + staggered children
    const outAnim = out.animate([{ opacity: 1, transform: "none" }, { opacity: 0, transform: `translateX(${-dir * 28}px) scale(0.985)` }],
                                { duration: Motion.reduced ? 1 : 200, easing: "cubic-bezier(.4,0,1,1)", fill: "forwards" });
    outAnim.onfinish = () => { out.hidden = true; outAnim.cancel(); };
    inn.hidden = false;
    inn.scrollTop = 0;
    if (name === "home") sizeBlob();                 // Home is measurable again
    Motion.animate(inn, [{ opacity: 0, transform: `translateX(${dir * 40}px)` }, { opacity: 1, transform: "none" }], { spring: "soft", fill: "none" });
    Motion.stagger(inn.querySelectorAll("[data-stagger]"), { from: 40 });
    if (name === "activity") { $("actBadge").hidden = true; seenEvents = lastEventCount; staggerFeed = true; }
    requestAnimationFrame(() => placeBlob(blobScreen(), true));
  }
  document.querySelectorAll(".tab").forEach((t) => {
    t.addEventListener("click", () => go(t.dataset.go));
    Motion.press(t, { scale: 0.9 });
  });
  document.addEventListener("keydown", (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.target.closest?.("input, textarea")) return;          // typing, not navigating
    const i = ["1", "2", "3", "4"].indexOf(e.key);
    if (i >= 0) go(SCREENS[i]);
  });

  // ------------------------------------------------------------ render
  const STATE = {
    disconnected: { label: "Not connected", btn: "Connect", blob: "idle" },
    handshaking:  { label: "Securing the tunnel…", btn: "Cancel", blob: "busy" },
    connected:    { label: "Connected for", btn: "Disconnect", blob: "live" },
    reconnecting: { label: "Reconnecting…", btn: "Disconnect", blob: "busy" },
    stopping:     { label: "Disconnecting…", btn: "Disconnecting", blob: "idle" },
    error:        { label: "Connection failed", btn: "Try again", blob: "error" },
  };
  let last = null, lastState = null, lastHandshakes = null, lastCounters = {}, busy = false;
  let waitingSince = null;              // when the current handshaking spell started
  let lastEventCount = 0, seenEvents = 0, staggerFeed = false;

  function setText(el, text) {
    if (el.textContent === text) return;
    if (!Motion.reduced && el.textContent && !document.body.classList.contains("no-anim")) {
      // starts at 50 % opacity: the old text is replaced instantly, so a label is never blank
      Motion.animate(el, [{ opacity: 0.5, transform: "translateY(5px) scale(0.97)" }, { opacity: 1, transform: "none" }], { spring: "snappy", fill: "none" });
    }
    el.textContent = text;
  }

  function render(s) {
    const st = STATE[s.state] ? s.state : "error";
    const S = STATE[st];
    const up = st === "connected";
    document.body.dataset.state = st;

    // environment
    $("demoStrip").hidden = !s.demo;
    $("demoChip").hidden = !s.demo;
    $("adminChip").hidden = !!s.admin || !!s.demo;

    // hero
    setText($("heroLabel"), S.label);
    timer.set(up && fmt.isNum(s.connected_s) ? hms(s.connected_s) : "00:00:00");
    const rx = up ? mbps(s.rates?.rx_Bps) : null, tx = up ? mbps(s.rates?.tx_Bps) : null;
    const total = fmt.isNum(rx) && fmt.isNum(tx) ? rx + tx : null;
    readout.set(fmtMbps(total));
    $("mbps").classList.toggle("is-unknown", !fmt.isNum(total));
    setRate($("rxRate"), rx); setRate($("txRate"), tx);
    blob.set({ mode: S.blob, energy: fmt.isNum(total) ? Math.log10(1 + total) / Math.log10(1 + 40) : 0 });

    setText($("connectLabel"), S.btn);
    const blocked = !s.admin && !s.demo;
    $("connectBtn").disabled = blocked && !up;

    // connect moment + rekeys: a pulse from the core (+ tunnel flash on Stats)
    if (lastState && lastState !== "connected" && up) { blob.pulse(); burst(); }
    if (up && lastHandshakes !== null && fmt.isNum(s.handshakes) && s.handshakes > lastHandshakes && lastHandshakes > 0) {
      blob.pulse(); topo.flash();
    }
    lastHandshakes = s.handshakes;
    lastState = st;

    // location pill + hint
    const rtt = up ? s.rtt_ms : null;
    const host = s.server ? `${s.server.host}:${s.server.port}` : fmt.DASH;
    $("locSub").textContent = fmt.isNum(rtt) ? `${host} · ${fmt.ms(rtt)} ms` : host;
    const r = s.routing || {};
    const chip = $("modeChip");
    chip.className = `mode-pill${up ? " is-ok" : ""}`;
    chip.lastElementChild.textContent = r.mode === "full" ? "Full" : "Split";
    chip.title = r.mode === "full" ? "Full tunnel: all IPv4 traffic uses the VPN" : "Split tunnel: only 10.8.0.0/24 uses the VPN";
    // the Android app (android/) runs this same UI; its snapshots say platform: "android"
    const phone = s.platform === "android";
    const me = phone ? "this phone" : "this PC";
    let hint = "";
    if (st === "error") hint = s.error || "";
    else if (blocked) hint = "Run the app as Administrator to connect (Wintun needs it).";
    else if (up) hint = r.mode === "full" ? `All IPv4 traffic is encrypted between ${me} and the Pi.` : `Traffic to 10.8.0.0/24 is encrypted between ${me} and the Pi.`;
    else if (st === "disconnected") hint = `${phone ? "Tap" : "Click"} Connect to start the encrypted tunnel.`;
    // no answer for a while: say so instead of spinning silently
    waitingSince = st === "handshaking" || st === "reconnecting" ? (waitingSince ?? Date.now()) : null;
    if (waitingSince && Date.now() - waitingSince > 8000)
      hint = "No answer from the Pi yet. Is the VPN service running on it? (systemctl status capstone-vpn)";
    $("homeHint").textContent = hint;
    $("homeHint").style.color = st === "error" ? "var(--critical)" : "";

    // ---------------- stats
    $("statsNow").textContent = up ? `${fmtMbps(total)} Mb/s right now` : "No active session";
    if (fmt.isNum(s.ts)) tpChart.push(s.ts, { rx: up ? s.rates?.rx_Bps : null, tx: up ? s.rates?.tx_Bps : null });
    topo.update({
      state: st,
      fwdPps: up ? s.rates?.tx_pps : null,
      revPps: up ? s.rates?.rx_pps : null,
      rtt: fmt.isNum(rtt) ? `${fmt.ms(rtt)} ms` : null,
      wan: r.mode === "full" ? { active: up, label: "all IPv4" } : { active: false, label: "not routed (split)" },
      nodes: [{ sub: fmt.text(s.tunnel_ip), label: phone ? "This phone" : "This PC", icon: phone ? "phone" : "laptop" }, null, null],
    });
    Tween.set($("rtt"), rtt, (v) => fmt.ms(v), 350);
    const age = up ? s.session_age_s : null;
    const rekeyIn = fmt.isNum(age) ? Math.max(0, REKEY_AFTER - age) : null;
    Tween.set($("rekeyIn"), rekeyIn, (v) => Math.round(v).toString(), 250);
    $("rekeyArc").style.strokeDasharray = `${fmt.isNum(age) ? Math.max(0, 1 - age / REKEY_AFTER) * 100 : 0} 100`;
    $("handshakes").textContent = fmt.isNum(s.handshakes) ? fmt.int(s.handshakes) : fmt.DASH;
    $("rxTotal").textContent = fmt.bytes(s.totals?.rx_bytes);
    $("txTotal").textContent = fmt.bytes(s.totals?.tx_bytes);

    // ---------------- security
    $("clientFp").textContent = fmt.text(s.client_fingerprint);
    $("serverFp").textContent = fmt.text(s.server?.fingerprint);
    $("tunIp").textContent = fmt.text(s.tunnel_ip);
    $("endpoint").textContent = host;
    const c = s.counters || {};
    for (const [id, key] of [["cAuth", "auth_failed"], ["cReplay", "replay_dropped"], ["cUnknown", "unknown_session"], ["cMalformed", "malformed"]]) {
      const el = $(id), v = c[key];
      el.textContent = fmt.isNum(v) ? fmt.int(v) : fmt.DASH;
      el.classList.toggle("is-zero", v === 0);
      const rising = fmt.isNum(v) && fmt.isNum(lastCounters[key]) && v > lastCounters[key];
      el.classList.toggle("is-rising", rising);
      if (rising && !Motion.reduced) el.animate([{ scale: "1" }, { scale: "1.25", offset: 0.35 }, { scale: "1" }], { duration: 420, easing: "cubic-bezier(.34,1.56,.64,1)" });
    }
    lastCounters = c;
    renderRouting(r, st);

    // ---------------- activity
    renderEvents(s.events || []);

    // fatal: loud, never "connected"
    if (s.fatal) { $("fatalMsg").textContent = s.fatal; $("fatal").hidden = false; }
    renderAccount(s);
    last = s;
    requestAnimationFrame(keepBlobOnSlot);           // text above may have changed the layout
    if (!SNAP && document.body.classList.contains("no-anim")) requestAnimationFrame(() => requestAnimationFrame(() => document.body.classList.remove("no-anim")));
  }

  // ------------------------------------------------------------ sign-in sheet
  // Shown while this device has no key the Pi knows (snapshot.account.needs_sign_in).
  let signinShown = false, signinPrefilled = false, submitting = false, submittedAt = 0;
  let localError = null, lastSigninError = null;
  function renderAccount(s) {
    const acc = s.account || {};
    const need = !!acc.needs_sign_in && !s.demo;
    const sheet = $("signin"), card = sheet.firstElementChild;
    if (need && !signinShown) {
      signinShown = true;
      sheet.hidden = false;
      if (!signinPrefilled) {
        signinPrefilled = true;
        $("siUser").value = acc.user || "";
        $("siDevice").value = acc.device_name || "";
      }
      if (!Motion.reduced && !SNAP) {
        sheet.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 260, easing: "ease-out" });
        Motion.animate(card, [{ opacity: 0, transform: "translateY(32px) scale(0.95)" },
                              { opacity: 1, transform: "none" }], { spring: "soft" });
      }
      setTimeout(() => ($("siUser").value ? $("siPass") : $("siUser")).focus({ preventScroll: true }), 150);
    } else if (!need && signinShown) {
      signinShown = false;
      submitting = false;
      $("siPass").value = "";
      const hide = () => {
        if (signinShown) return;                                        // shown again meanwhile
        sheet.hidden = true;
        sheet.getAnimations().concat(card.getAnimations()).forEach((x) => x.cancel());
      };
      if (Motion.reduced) hide();
      else {
        Motion.animate(card, [{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translateY(-18px) scale(0.97)" }],
                       { spring: "snappy", fill: "forwards" });
        sheet.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 320, delay: 80, fill: "forwards", easing: "ease-in" }).onfinish = hide;
        setTimeout(hide, 700);              // even if animations are paused (background WebView)
      }
      if (acc.user) toast(`Signed in as ${acc.user}`);
      return;
    }
    if (!need) return;
    if (submitting && !acc.busy && s.ts > submittedAt) submitting = false; // the worker finished
    const busy = !!acc.busy || submitting;
    sheet.classList.toggle("is-busy", busy);
    $("siGo").disabled = busy;
    for (const id of ["siUser", "siPass", "siDevice"]) $(id).disabled = busy;
    setText($("siGoLabel"), busy ? "Signing in…" : "Sign in");
    const err = busy ? null : (localError || acc.error);
    $("siErr").hidden = !err;
    if (err) $("siErr").textContent = err;
    if (err && err !== lastSigninError) nope(card);                       // a new refusal: shake once
    lastSigninError = err;
    $("siServer").textContent = s.server ? `${s.server.host}:${s.server.port}` +
      (s.server.fingerprint ? ` · server key ${s.server.fingerprint}` : "") : "";
  }

  $("signinForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (submitting || !source?.signIn) return;
    const user = $("siUser").value.trim(), pass = $("siPass").value, device = $("siDevice").value.trim();
    localError = !user ? "Enter your username." : !pass ? "Enter your password." : null;
    if (localError) {
      if (last) renderAccount(last);
      (!user ? $("siUser") : $("siPass")).focus();
      return;
    }
    submitting = true;
    submittedAt = Date.now() / 1000;      // only snapshots taken after this can end "busy"
    if (last) renderAccount(last);
    let r;
    try { r = await source.signIn(user, pass, device); }
    catch (err) { r = { ok: false, error: String(err) }; }
    if (!r?.ok) {
      submitting = false;
      localError = r?.error || "Sign-in failed.";
      if (last) renderAccount(last);
      return;
    }
    // poll quickly until the worker answers (the normal poll is once a second)
    const quick = setInterval(() => { if (!submitting) clearInterval(quick); else poll(); }, 250);
    setTimeout(() => clearInterval(quick), 15000);
  });
  for (const id of ["siUser", "siPass", "siDevice"]) $(id).addEventListener("input", () => { localError = null; });
  Motion.press($("siGo"));

  function setRate(el, v) {
    el.textContent = fmtMbps(v);
    el.classList.toggle("is-unknown", !fmt.isNum(v));
  }

  // Routing: split is the default mode; full tunnel / kill switch unlock only when
  // vpn_client.routing_mode_problem() (via the backend) says they're safe here.
  function renderRouting(r, st) {
    const idle = st === "disconnected" || st === "error";
    const full = r.mode === "full";
    const segSplit = $("segSplit"), segFull = $("segFull");
    segSplit.classList.toggle("is-active", !full); segSplit.setAttribute("aria-checked", String(!full));
    segFull.classList.toggle("is-active", full); segFull.setAttribute("aria-checked", String(full));
    // locked options stay clickable so a click can explain itself (shake + reason), but never act
    const fullLocked = !r.full_tunnel_allowed || !idle;
    segFull.classList.toggle("is-locked", fullLocked); segFull.setAttribute("aria-disabled", String(fullLocked));
    segSplit.classList.toggle("is-locked", !idle); segSplit.setAttribute("aria-disabled", String(!idle));
    moveThumb(full ? 1 : 0);
    $("segFullLock").style.display = r.full_tunnel_allowed ? "none" : "";
    $("modeDesc").textContent = full ? "All IPv4 traffic goes through the VPN." : "Only 10.8.0.0/24 goes through the VPN.";
    const rowFull = $("rowFull");
    rowFull.hidden = !!r.full_tunnel_allowed;
    rowFull.title = r.full_tunnel_reason || "";
    $("fullShort").textContent = fmt.text(r.full_tunnel_short);
    const killOk = !!r.kill_switch_allowed;
    const rowKill = $("rowKill"), kt = $("killToggle");
    rowKill.classList.toggle("locked", !killOk);
    rowKill.title = killOk ? "" : (r.kill_switch_reason || "");
    $("killShort").textContent = killOk ? (r.kill_switch ? "On: traffic outside the tunnel is blocked." : "Block all traffic outside the tunnel.") : fmt.text(r.kill_switch_short);
    kt.classList.toggle("is-on", !!r.kill_switch);
    kt.classList.toggle("is-locked", !killOk || !idle);
    kt.setAttribute("aria-checked", String(!!r.kill_switch));
    kt.setAttribute("aria-disabled", String(!killOk || !idle));
  }

  let thumbAt = null;
  function moveThumb(i) {
    if (i === thumbAt) return;
    const th = $("segThumb"), xf = `translateX(${i ? "calc(100% + 4px)" : "0px"})`;
    if (thumbAt !== null && !Motion.reduced) Motion.animate(th, [{ transform: th.style.transform || "translateX(0px)" }, { transform: xf }], { spring: "bouncy", fill: "none" });
    th.style.transform = xf;
    thumbAt = i;
  }
  function nope(el, note) {                           // a locked control was clicked: shake + point at the reason
    if (Motion.reduced) return;
    el.classList.remove("shake"); void el.offsetWidth; el.classList.add("shake");
    if (note) { note.classList.remove("flash-note"); void note.offsetWidth; note.classList.add("flash-note"); }
  }

  const SEV = { ok: ["ok", "#i-check"], info: ["info", "#i-info"], warn: ["warn", "#i-alert"], warning: ["warn", "#i-alert"], critical: ["critical", "#i-alert"], error: ["critical", "#i-alert"] };
  // the icon follows what happened (a rekey is routine, not a warning); colour still follows severity
  function eventIcon(e) {
    if (e.level === "warn" || e.level === "warning" || e.level === "critical" || e.level === "error") return null;
    if (/rekey|renew/i.test(e.text)) return "#i-refresh";
    if (/handshake complete|tunnel up/i.test(e.text)) return "#i-check";
    if (/connecting|disconnect|stopp/i.test(e.text)) return "#i-power";
    return null;
  }
  // "Handshake renewed (rekey) (session #13, 6 ms)" -> title + a quieter detail line
  function splitEvent(text) {
    const m = /^(.*\S)\s*\(([^()]*)\)\s*$/.exec(text);
    if (!m || /^rekey$/i.test(m[2])) return [text, ""];
    return [m[1], m[2].replace(/,\s*/g, " · ")];
  }
  let lastEventsKey = "";
  function renderEvents(events) {
    const key = events.length ? `${events.length}:${events[events.length - 1].ts}` : "0";
    lastEventCount = events.length;
    if (current !== "activity" && events.length > seenEvents) $("actBadge").hidden = false;
    if (key === lastEventsKey && !staggerFeed) return;
    const prevKey = lastEventsKey;
    lastEventsKey = key;
    const feed = $("feed");
    $("feedEmpty").hidden = events.length > 0;
    const prevTop = feed.firstElementChild?.dataset.key;
    feed.replaceChildren(...events.slice(-60).reverse().map((e) => {
      const li = document.createElement("li");
      li.dataset.key = `${e.ts}:${e.text}`;
      const [cls, sevIcon] = SEV[e.level] || SEV.info;
      const icon = eventIcon(e) || sevIcon;
      const [title, meta] = splitEvent(String(e.text || ""));
      li.innerHTML = `<span class="sev ${cls}"><svg><use href="${icon}"/></svg></span><span class="ev-text"><b></b><span class="ev-meta"></span></span><time></time>`;
      li.querySelector("b").textContent = title;
      li.querySelector(".ev-meta").textContent = meta;
      if (!meta) li.querySelector(".ev-meta").remove();
      li.querySelector("time").textContent = fmt.time(e.ts);
      return li;
    }));
    if (current === "activity") {
      if (staggerFeed) Motion.stagger(feed.children, { step: 35, from: 80 });
      else if (prevKey) {                                  // only the new ones spring in
        const fresh = [];
        for (const li of feed.children) { if (li.dataset.key === prevTop) break; fresh.push(li); }
        Motion.stagger(fresh, { y: -10, step: 40 });
      }
      seenEvents = events.length;
    }
    staggerFeed = false;
  }

  // ------------------------------------------------------------ actions
  async function call(fn) {
    if (busy || !source) return;
    busy = true;
    try {
      const res = await fn();
      if (res && res.ok === false && res.error) render(Object.assign({}, last, { state: "error", error: res.error }));
    } catch (e) { console.error(e); }
    finally { busy = false; poll(); }
  }
  $("connectBtn").addEventListener("click", () => {
    const st = last?.state;
    if ($("connectBtn").disabled) return;
    call(() => (st === "connected" || st === "handshaking" || st === "reconnecting" ? source.disconnect() : source.connect()));
  });
  Motion.press($("connectBtn"), { scale: 0.93 });

  // click ripple from the exact pointer position
  $("connectBtn").addEventListener("pointerdown", (e) => {
    const btn = $("connectBtn");
    if (btn.disabled || Motion.reduced) return;
    const fx = btn.querySelector(".big-btn-fx"), r = btn.getBoundingClientRect();
    const d = Math.hypot(r.width, r.height) * 2;
    const rip = document.createElement("span");
    rip.className = "ripple";
    Object.assign(rip.style, { left: `${e.clientX - r.left}px`, top: `${e.clientY - r.top}px`, width: `${d}px`, height: `${d}px` });
    fx.appendChild(rip);
    setTimeout(() => rip.remove(), 750);
  });

  // magnetic button + blob parallax: both follow the pointer a little over the hero
  // (independent `translate` property, so it composes with layout transforms and press `scale`)
  const hero = document.querySelector(".hero");
  let magRaf = 0, magPos = null;
  hero.addEventListener("pointermove", (e) => {
    if (Motion.reduced || blobScreen() !== "home") return;
    magPos = e;
    if (magRaf) return;
    magRaf = requestAnimationFrame(() => {
      magRaf = 0;
      // the pointer may have left (or the screen changed) after this frame was queued:
      // re-applying the offset then would leave the orb/button stuck off-centre
      if (!magPos || blobScreen() !== "home") return;
      const btn = $("connectBtn"), b = btn.getBoundingClientRect(), h = hero.getBoundingClientRect();
      const clamp = (v, m) => Math.max(-m, Math.min(m, v));
      const bx = magPos.clientX - (b.left + b.width / 2), by = magPos.clientY - (b.top + b.height / 2);
      const near = Math.hypot(bx, by) < 170 && !btn.disabled;
      btn.style.translate = near ? `${clamp(bx * 0.08, 7)}px ${clamp(by * 0.12, 5) - 2}px` : "0px 0px";
      const hx = magPos.clientX - (h.left + h.width / 2), hy = magPos.clientY - (h.top + h.height / 2);
      wrap.style.translate = `${clamp(hx * 0.025, 8)}px ${clamp(hy * 0.025, 8)}px`;
    });
  });
  function resetMagnet(instant = false) {
    if (magRaf) { cancelAnimationFrame(magRaf); magRaf = 0; }
    magPos = null;
    for (const el of [$("connectBtn"), wrap]) {
      if (!el.style.translate) continue;
      if (!instant && !Motion.reduced) Motion.animate(el, [{ translate: el.style.translate }, { translate: "0px 0px" }], { spring: "bouncy", fill: "none" });
      el.style.translate = "";
    }
  }
  hero.addEventListener("pointerleave", () => resetMagnet());

  // the tunnel just came up: a small spark burst from the button
  function burst() {
    if (Motion.reduced) return;
    const host = $("burst"), colors = ["#ffd27a", "#ffa53d", "#ff7410", "#fff3dc"];
    for (let i = 0; i < 14; i++) {
      const p = document.createElement("i"), a = (-Math.PI) * (0.08 + 0.84 * (i / 13)) + (Math.random() - 0.5) * 0.25;
      const dist = 70 + Math.random() * 60;
      p.style.background = colors[i % colors.length];
      host.appendChild(p);
      p.animate([{ transform: "translate(0,0) scale(1)", opacity: 1 },
                 { transform: `translate(${Math.cos(a) * dist}px, ${Math.sin(a) * dist}px) scale(0.2)`, opacity: 0 }],
                { duration: 700 + Math.random() * 300, easing: "cubic-bezier(.2,.7,.3,1)", fill: "forwards" })
        .onfinish = () => p.remove();
    }
  }

  // location row -> Security (routing + keys); same press feel as every button
  $("locGo").addEventListener("click", () => go("security"));
  Motion.press($("locGo"), { scale: 0.86 });
  document.querySelector(".location").addEventListener("click", (e) => { if (!e.target.closest("#locGo")) go("security"); });

  $("segSplit").addEventListener("click", () => {
    if ($("segSplit").classList.contains("is-locked")) return nope($("segmented"), $("modeDesc"));
    if (last?.routing?.mode === "full") call(() => source.setRouting(false, false));
  });
  $("segFull").addEventListener("click", () => {
    if ($("segFull").classList.contains("is-locked")) return nope($("segmented"), $("rowFull"));
    if (last?.routing?.mode !== "full") call(() => source.setRouting(true, false));
  });
  $("killToggle").addEventListener("click", () => {
    const r = last?.routing;
    if (r?.kill_switch_allowed && (last.state === "disconnected" || last.state === "error")) call(() => source.setRouting(true, !r.kill_switch));
    else nope($("killToggle"), $("killShort"));
  });
  Motion.press($("killToggle"), { scale: 0.9 });

  // copy a key fingerprint with a click (only real values, never the dash)
  let toastTimer = 0;
  function toast(text, ok = true) {
    const t = $("toast");
    t.innerHTML = ok ? `<svg><use href="#i-check"/></svg><span></span>` : `<span></span>`;
    t.lastElementChild.textContent = text;
    t.hidden = false;
    if (!Motion.reduced) t.animate([{ opacity: 0, translate: "-50% 12px", scale: "0.92" }, { opacity: 1, translate: "-50% 0", scale: "1" }], { duration: 380, easing: "cubic-bezier(.34,1.56,.64,1)" });
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      const a = t.animate([{ opacity: 1 }, { opacity: 0, translate: "-50% 8px" }], { duration: Motion.reduced ? 1 : 220, fill: "forwards" });
      a.onfinish = () => { t.hidden = true; a.cancel(); };
    }, 1600);
  }
  for (const id of ["clientFp", "serverFp"]) {
    $(id).addEventListener("click", async () => {
      const v = $(id).textContent;
      if (!v || v === fmt.DASH) return;
      try { await navigator.clipboard.writeText(v); toast(`${id === "clientFp" ? "Your" : "Server"} key fingerprint copied`); }
      catch { toast("Copy is not available here", false); }
    });
  }
  $("fatalAck").addEventListener("click", () => { $("fatal").hidden = true; source?.ackFatal?.(); });
  Motion.press($("fatalAck"));

  // ------------------------------------------------------------ data sources
  let source = null;
  function pywebviewSource() {
    const api = window.pywebview.api;
    return {
      status: () => api.status(),
      connect: () => api.connect(),
      disconnect: () => api.disconnect(),
      setRouting: (full, ks) => api.set_routing(full, ks),
      ackFatal: () => api.ack_fatal(),
      signIn: (user, password, device) => api.sign_in(user, password, device),
    };
  }

  /* DEMO source: simulated values for design review only. Every snapshot carries
     demo: true, which shows the striped "Demo data" strip and chip. */
  function demoSource() {
    const t0 = Date.now() / 1000;
    let state = params.get("state") || "disconnected";
    let sessStart = t0 - Number(params.get("age") || 78);
    let upSince = t0 - Number(params.get("up") || 1460);
    let handshakes = state === "connected" ? Number(params.get("hs") || 13) : 0;
    let totals = state === "connected" ? { rx_bytes: 412e6, tx_bytes: 61e6 } : null;
    let rx = 0, tx = 0, rtt = 2.6;
    const scale = Number(params.get("mbps") || 18) / 18;
    const events = [];
    const ev = (level, text, ts) => events.push({ ts: ts ?? Date.now() / 1000, level, text });
    const counters = { auth_failed: 0, replay_dropped: 0, unknown_session: 0, malformed: 0 };
    if (state === "connected") {
      ev("info", "Connecting to 192.168.137.42:5555 (split tunnel)", upSince - 1);
      ev("ok", "Handshake complete with server (session #1, 7 ms)", upSince);
      ev("ok", "Tunnel UP: server 10.8.0.1 answered (rtt 2.9 ms)", upSince);
      for (let i = 2; i <= handshakes; i++) ev("info", `Handshake renewed (rekey) (session #${i}, 6 ms)`, upSince + (i - 1) * 120);
    }
    if (state === "error") ev("critical", "Tunnel stopped: worker thread(s) died: tx");
    const wave = (t) => ({
      rx: scale * 2.0e6 * (0.55 + 0.45 * Math.sin(t / 7) ** 2) + 1e5 * Math.random(),
      tx: scale * 2.6e5 * (0.6 + 0.4 * Math.cos(t / 5.4) ** 2) + 2e4 * Math.random(),
    });
    if (state === "connected") tpChart.setData(Array.from({ length: 60 }, (_, i) => Object.assign({ t: t0 - 60 + i }, wave(t0 - 60 + i))));
    return {
      status() {
        const now = Date.now() / 1000;
        if (state === "connected") {
          if (now - sessStart >= REKEY_AFTER) { sessStart = now; handshakes++; ev("info", `Handshake renewed (rekey) (session #${handshakes}, 6 ms)`); }
          ({ rx, tx } = wave(now));
          totals.rx_bytes += rx; totals.tx_bytes += tx;
          if (Math.round(now) % 10 === 0) rtt = Math.max(1.4, 2.4 + (Math.random() - 0.5) * 1.6);
        }
        return Promise.resolve({
          demo: true, ts: now, state, admin: true,
          error: state === "error" ? "Tunnel stopped: worker thread(s) died: tx" : null, fatal: null,
          tunnel_ip: "10.8.0.2", mtu: 1420,
          server: { host: "192.168.137.42", port: 5555, fingerprint: "DEMO-srv-key" },
          client_fingerprint: "DEMO-cli-key",
          connected_s: state === "connected" ? now - upSince : null,
          session_age_s: state === "connected" ? now - sessStart : null,
          handshakes, rtt_ms: state === "connected" ? rtt : null,
          rates: { rx_Bps: rx, tx_Bps: tx, rx_pps: rx / 1100, tx_pps: tx / 160 },
          totals, counters,
          routing: {
            mode: "split", full_tunnel_allowed: false, kill_switch: false, kill_switch_allowed: false,
            full_tunnel_short: "blocked, this PC is the Pi's ICS gateway.",
            full_tunnel_reason: "Refusing --full-tunnel: 192.168.137.42 is on the Windows ICS subnet 192.168.137.0/24, so this PC is the server's Internet gateway. Full tunnel would loop the server's own traffic back into the VPN. Use split tunnel here, or full tunnel from another machine (e.g. the Kali VM).",
            kill_switch_short: "Requires full tunnel.",
            kill_switch_reason: "--kill-switch only makes sense with --full-tunnel: in split-tunnel mode your normal Internet traffic never enters the VPN, so a kill switch would just cut it off.",
          },
          events: events.slice(),
        });
      },
      connect() {
        state = "handshaking"; ev("info", "Connecting to 192.168.137.42:5555 (split tunnel)");
        setTimeout(() => {
          const now = Date.now() / 1000;
          state = "connected"; sessStart = upSince = now; handshakes = 1; totals = { rx_bytes: 0, tx_bytes: 0 };
          ev("ok", "Handshake complete with server (session #1, 7 ms)");
          ev("ok", "Tunnel UP: server 10.8.0.1 answered (rtt 2.6 ms)");
        }, 1800);
        return Promise.resolve({ ok: true });
      },
      disconnect() {
        state = "stopping";
        setTimeout(() => { state = "disconnected"; totals = null; ev("info", "Disconnected; adapter removed"); }, 800);
        return Promise.resolve({ ok: true });
      },
      setRouting() { return Promise.resolve({ ok: false, error: "Demo mode: routing is fixed" }); },
    };
  }

  // ------------------------------------------------------------ boot
  let polling = false;
  async function poll() {
    if (!source || polling) return;
    polling = true;
    try { render(await source.status()); }
    catch (e) { console.error(e); }
    finally { polling = false; }
  }
  function start(src) {
    source = src;
    applyLayout();
    sizeBlob();
    placeBlob(blobScreen(), false);
    moveIndicator(false);
    poll();
    setInterval(poll, 1000);
    if (params.get("screen")) setTimeout(() => go(params.get("screen")), 50);
  }
  /* No engine behind the page (opened as a plain web page). Honest data only:
     say so and show nothing invented; every action is refused. */
  function noEngineSource() {
    const msg = "The VPN engine isn't running. Open CapstoneVPN with Launch CapstoneVPN.cmd on the laptop, or the Android app; this page on its own can't connect.";
    const refuse = () => Promise.resolve({ ok: false, error: msg });
    return {
      status: () => Promise.resolve({
        demo: false, ts: Date.now() / 1000, state: "error", admin: true, error: msg, fatal: null,
        tunnel_ip: null, mtu: null, server: null, client_fingerprint: null, session_age_s: null,
        connected_s: null, rekey_after_s: REKEY_AFTER, handshakes: null, rtt_ms: null, rtt_seq: 0,
        rates: { rx_Bps: null, tx_Bps: null, rx_pps: null, tx_pps: null }, totals: null, counters: null,
        routing: { mode: "split", full_tunnel_allowed: false, full_tunnel_short: "no VPN engine.", full_tunnel_reason: msg,
                   kill_switch: false, kill_switch_allowed: false, kill_switch_short: "no VPN engine.", kill_switch_reason: msg },
        account: null, events: [],
      }),
      connect: refuse, disconnect: refuse, setRouting: refuse, ackFatal: refuse, signIn: refuse,
    };
  }

  if (params.has("demo") || params.has("state")) start(demoSource());
  else if (window.pywebview?.api) start(pywebviewSource());
  else {
    let started = false;
    window.addEventListener("pywebviewready", () => {
      if (!started) { started = true; start(pywebviewSource()); }
      else { source = pywebviewSource(); poll(); }        // the engine was just slow to attach
    });
    setTimeout(() => { if (!started && !window.pywebview?.api) { started = true; start(noEngineSource()); } }, 600);
  }
})();
