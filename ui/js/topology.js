/* ==========================================================================
   Topology strip: the signature element shared by the client and the dashboard.

     [This PC] ===== encrypted tunnel ===== [Pi gateway] ----- [Internet]

   - Packets flow as glowing particles whose spawn rate follows the REAL packet
     rate (pps) passed to update(); no traffic -> no particles.
   - The tunnel looks sealed (solid, glowing) only when a session is up,
     flickers while handshaking, turns red on error, and flashes on a rekey.
   - Light on CPU: one canvas, a pre-rendered glow sprite, max 70 particles, and
     the rAF loop sleeps when nothing is moving and no animation is due.

   new Topology(el, {
     nodes: [{label, sub, icon: "laptop"|"phone"|"pi"|"globe"}, x3],   // left -> right
     tunnelLabel: "ChaCha20-Poly1305 · UDP 5555",
   })
   topo.update({
     state: "disconnected"|"handshaking"|"connected"|"reconnecting"|"error"|"stopping",
     fwdPps, revPps,          // left->right and right->left packets/s through the tunnel (null = unknown)
     rtt: "2.4 ms" | null,    // label under the tunnel
     wan: { active: bool, label: "not routed (split tunnel)" },
     nodes: [{sub}, ...],     // optional live sub-labels (IPs)
   })
   topo.flash()               // rekey: brief bright pulse along the tunnel
   ========================================================================== */
(function (global) {
  "use strict";
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const MAX_PARTICLES = 40;

  function hexToRgb(h) {
    h = h.replace("#", "");
    if (h.length === 3) h = h.split("").map((c) => c + c).join("");
    const n = parseInt(h, 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  function glowSprite(hex, size = 24) {
    const c = document.createElement("canvas");
    c.width = c.height = size * 2;
    const g = c.getContext("2d");
    const [r, gg, b] = hexToRgb(hex);
    const grad = g.createRadialGradient(size, size, 0, size, size, size);
    grad.addColorStop(0, `rgba(255,255,255,0.95)`);
    grad.addColorStop(0.18, `rgba(${r},${gg},${b},0.9)`);
    grad.addColorStop(0.45, `rgba(${r},${gg},${b},0.25)`);
    grad.addColorStop(1, `rgba(${r},${gg},${b},0)`);
    g.fillStyle = grad;
    g.fillRect(0, 0, size * 2, size * 2);
    return c;
  }

  class Topology {
    constructor(el, opts) {
      this.el = el;
      this.o = Object.assign({ tunnelLabel: "" }, opts);
      this.nodes = this.o.nodes.map((n) => Object.assign({}, n));
      this.s = { state: "disconnected", fwdPps: null, revPps: null, rtt: null, wan: { active: false, label: "" } };
      this.particles = [];
      this.acc = { fwd: 0, rev: 0 };
      this.flashT = -1e9;
      this.last = performance.now();
      this.canvas = document.createElement("canvas");
      // absolute: the canvas must never feed back into the container's size
      if (getComputedStyle(el).position === "static") el.style.position = "relative";
      this.canvas.style.cssText = "position:absolute;inset:0;display:block;width:100%;height:100%";
      el.appendChild(this.canvas);
      this.ctx = this.canvas.getContext("2d");
      this.sprites = { fwd: glowSprite(css("--tx") || "#8e70ee"), rev: glowSprite(css("--rx") || "#169ac4") };
      this._raf = 0;
      this._visible = true;
      new ResizeObserver(() => this._resize()).observe(el);
      document.addEventListener("visibilitychange", () => { this._visible = !document.hidden; this._kick(); });
      this._resize();
    }
    update(s) {
      if (s.nodes) s.nodes.forEach((n, i) => n && Object.assign(this.nodes[i], n));
      Object.assign(this.s, s);
      this._kick();
    }
    flash() { this.flashT = performance.now(); this._kick(); }

    _resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      this.w = this.el.clientWidth; this.h = this.el.clientHeight;
      if (!this.w || !this.h) return;
      this.canvas.width = Math.round(this.w * dpr);
      this.canvas.height = Math.round(this.h * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this._kick();
    }
    _kick() { if (!this._raf && this._visible) this._raf = requestAnimationFrame((t) => this._frame(t)); }

    _geom() {
      const w = this.w, h = this.h;
      const box = h >= 150 ? 50 : 44;
      const cy = Math.round(Math.max(box / 2 + 30, (h - 40) / 2 + 8));   // leave room for labels below
      const pad = box / 2 + 22;
      const xs = [pad, Math.round(w * 0.6), w - pad];
      return { cy, xs, box, tubeR: 12 };
    }

    // particles per second shown for a real packet rate (log scale, capped)
    static _visualRate(pps) {
      if (!(pps > 0)) return 0;
      return Math.min(11, 1.5 + 2.1 * Math.log2(1 + pps));
    }

    _frame(now) {
      this._raf = 0;
      const dt = Math.min(0.1, (now - this.last) / 1000);
      this.last = now;
      const { ctx, w, h } = this;
      if (!w) return;
      const g = this._geom();
      const st = this.s.state;
      const up = st === "connected";
      const busy = st === "handshaking" || st === "reconnecting";

      // spawn particles from the real rates (only when a session carries traffic)
      if (up) {
        for (const dir of ["fwd", "rev"]) {
          const pps = dir === "fwd" ? this.s.fwdPps : this.s.revPps;
          this.acc[dir] += Topology._visualRate(pps) * dt;
          // one even stream per lane: same speed for all, and a minimum gap to the
          // previous particle, so they never overtake or pile into a smear
          const newest = this.particles.reduce((m, q) => (q.dir === dir ? Math.min(m, q.p) : m), 1);
          if (this.acc[dir] >= 1 && newest >= 0.07 && this.particles.length < MAX_PARTICLES) {
            this.acc[dir] -= 1;
            this.particles.push({ dir, p: 0, v: 0.5 });
          }
          if (this.acc[dir] > 3) this.acc[dir] = 0;
        }
      } else {
        this.particles.length = 0;
        this.acc.fwd = this.acc.rev = 0;
      }
      for (const p of this.particles) p.p += p.v * dt;
      this.particles = this.particles.filter((p) => p.p < 1);

      ctx.clearRect(0, 0, w, h);
      const accent = css("--accent"), warn = css("--warn"), crit = css("--critical");
      const line = css("--line-strong"), ink2 = css("--ink-2"), ink3 = css("--ink-3"), ink1 = css("--ink-1");
      const tone = up ? accent : busy ? warn : st === "error" ? crit : ink3;
      const x0 = g.xs[0] + g.box / 2 + 10, x1 = g.xs[1] - g.box / 2 - 10;
      const flashK = Math.max(0, 1 - (now - this.flashT) / 900);

      // ---------- WAN link (Pi -> Internet)
      const wx0 = g.xs[1] + g.box / 2 + 10, wx1 = g.xs[2] - g.box / 2 - 10;
      ctx.save();
      ctx.strokeStyle = this.s.wan?.active ? ink2 : line;
      ctx.lineWidth = 1.5;
      ctx.setLineDash(this.s.wan?.active ? [] : [3, 5]);
      ctx.beginPath(); ctx.moveTo(wx0, g.cy); ctx.lineTo(wx1, g.cy); ctx.stroke();
      ctx.restore();
      // the label must fit between the Pi and Internet nodes: wrap "not routed (split)" onto two lines when narrow
      this._fitText(this.s.wan?.label || "", (wx0 + wx1) / 2, g.cy - 14, wx1 - wx0 + 8, ink3, "500 10.5px");

      // ---------- tunnel
      ctx.save();
      const r = g.tubeR;
      if (up) {
        // sealed tube: soft fill + glowing outline
        const grad = ctx.createLinearGradient(x0, 0, x1, 0);
        grad.addColorStop(0, "rgba(255,138,31,0.10)");
        grad.addColorStop(0.5, `rgba(255,138,31,${0.22 + flashK * 0.3})`);
        grad.addColorStop(1, "rgba(255,138,31,0.10)");
        ctx.fillStyle = grad;
        this._capsule(x0, g.cy - r, x1 - x0, 2 * r, r); ctx.fill();
        ctx.shadowColor = `rgba(255,138,31,${0.45 + flashK * 0.5})`;
        ctx.shadowBlur = 10 + flashK * 18;
        ctx.strokeStyle = accent; ctx.globalAlpha = 0.75 + flashK * 0.25; ctx.lineWidth = 1.4;
        this._capsule(x0, g.cy - r, x1 - x0, 2 * r, r); ctx.stroke();
        // flash: a bright band sweeping along the tube
        if (flashK > 0) {
          const fx = x0 + (1 - flashK) * (x1 - x0);
          const fg = ctx.createLinearGradient(fx - 60, 0, fx + 60, 0);
          fg.addColorStop(0, "rgba(255,196,120,0)"); fg.addColorStop(0.5, `rgba(255,196,120,${0.5 * flashK})`); fg.addColorStop(1, "rgba(255,196,120,0)");
          ctx.shadowBlur = 0; ctx.globalAlpha = 1; ctx.fillStyle = fg;
          this._capsule(x0, g.cy - r, x1 - x0, 2 * r, r); ctx.fill();
        }
      } else if (busy) {
        // flickering, dashed outline while keys are being agreed
        ctx.globalAlpha = 0.45 + 0.4 * Math.abs(Math.sin(now / 140)) * (0.6 + 0.4 * Math.random());
        ctx.strokeStyle = tone; ctx.lineWidth = 1.4; ctx.setLineDash([6, 6]);
        ctx.lineDashOffset = -now / 30;
        this._capsule(x0, g.cy - r, x1 - x0, 2 * r, r); ctx.stroke();
      } else {
        ctx.strokeStyle = st === "error" ? crit : line; ctx.lineWidth = 1.5; ctx.setLineDash([3, 5]);
        ctx.beginPath(); ctx.moveTo(x0, g.cy); ctx.lineTo(x1, g.cy); ctx.stroke();
      }
      ctx.restore();

      // particles (additive glow sprites inside the tube lanes)
      if (this.particles.length) {
        ctx.save();
        for (const p of this.particles) {
          const lane = p.dir === "fwd" ? -4.5 : 4.5;          // sent above, received below
          const t = p.dir === "fwd" ? p.p : 1 - p.p;
          const x = x0 + 10 + t * (x1 - x0 - 20), y = g.cy + lane;
          ctx.globalAlpha = Math.min(1, p.p * 8, (1 - p.p) * 8);
          ctx.drawImage(this.sprites[p.dir], x - 6, y - 6, 12, 12);
        }
        ctx.restore();
      }

      // tunnel labels: what protects it (above) and the live RTT (below)
      const mid = (x0 + x1) / 2;
      // longest label that fits over the tube (never spills into the node icons)
      const options = up ? [this.o.tunnelLabel, "ChaCha20"] : busy ? (st === "handshaking" ? ["agreeing keys · X25519 handshake", "X25519 handshake…", "handshake…"] : ["re-establishing session…", "reconnecting…"])
                : st === "error" ? ["tunnel down"] : ["no tunnel"];
      const top = this._fitting(options, x1 - x0 + 24, `600 10.5px ${css("--font-mono")}`, 20);
      this._badge(mid, g.cy - r - 13, top, up ? accent : busy ? warn : st === "error" ? crit : ink3, up);
      if (up && this.s.rtt) this._text(`rtt ${this.s.rtt}`, mid, g.cy + r + 16, ink3, "500 10.5px", "center", true);

      // ---------- nodes
      this.nodes.forEach((n, i) => {
        const x = g.xs[i];
        const lit = i === 0 || (i === 1 && (up || busy)) || (i === 2 && this.s.wan?.active);
        this._node(x, g.cy, g.box, n.icon, lit ? (i < 2 && up ? accent : ink1) : ink3, lit && up && i < 2);
        this._text(n.label, x, g.cy + g.box / 2 + 17, lit ? ink1 : ink2, "600 11.5px", "center");
        if (n.sub) this._text(n.sub, x, g.cy + g.box / 2 + 31, ink3, "500 10.5px", "center", true);
      });

      const animating = this.particles.length || busy || flashK > 0 || (up && ((this.s.fwdPps || 0) > 0 || (this.s.revPps || 0) > 0));
      if (animating) this._kick();
    }

    _capsule(x, y, w, h, r) {
      const c = this.ctx;
      c.beginPath();
      c.moveTo(x + r, y); c.lineTo(x + w - r, y); c.arc(x + w - r, y + r, r, -Math.PI / 2, Math.PI / 2);
      c.lineTo(x + r, y + h); c.arc(x + r, y + r, r, Math.PI / 2, -Math.PI / 2); c.closePath();
    }
    /** first option whose rendered width (+pad) fits maxW; the last one otherwise */
    _fitting(options, maxW, font, pad = 0) {
      const c = this.ctx; c.font = font;
      return options.find((t) => c.measureText(t).width + pad <= maxW) || options[options.length - 1];
    }
    /** centred text that wraps at " (" or the middle space when wider than maxW */
    _fitText(t, x, y, maxW, color, font) {
      if (!t) return;
      const c = this.ctx; c.font = `${font} ${css("--font-ui")}`;
      if (c.measureText(t).width <= maxW) return this._text(t, x, y, color, font, "center");
      let cut = t.indexOf(" (");
      if (cut < 0) { const sp = [...t.matchAll(/ /g)].map((m) => m.index); cut = sp.length ? sp[Math.floor(sp.length / 2)] : -1; }
      if (cut < 0) return this._text(t, x, y, color, font, "center");
      this._text(t.slice(0, cut).trim(), x, y - 9, color, font, "center");
      this._text(t.slice(cut).trim(), x, y + 3, color, font, "center");
    }
    _text(t, x, y, color, font, align = "left", mono = false) {
      if (!t) return;
      const c = this.ctx;
      c.font = `${font} ${mono ? css("--font-mono") : css("--font-ui")}`;
      c.fillStyle = color; c.textAlign = align; c.textBaseline = "middle";
      c.fillText(t, x, y);
    }
    _badge(x, y, text, color, glow) {
      const c = this.ctx;
      c.font = `600 10.5px ${css("--font-mono")}`;
      const tw = c.measureText(text).width, bw = tw + 20, bh = 18;
      c.save();
      c.fillStyle = css("--surface-1");
      c.strokeStyle = color; c.globalAlpha = 1; c.lineWidth = 1;
      if (glow) { c.shadowColor = "rgba(255,138,31,0.35)"; c.shadowBlur = 8; }
      this._capsule(x - bw / 2, y - bh / 2, bw, bh, bh / 2); c.fill();
      c.shadowBlur = 0; c.globalAlpha = 0.55; c.stroke();
      c.restore();
      this._text(text, x, y + 0.5, color, "600 10.5px", "center", true);
    }
    _node(x, y, s, icon, color, glow) {
      const c = this.ctx, h = s / 2;
      c.save();
      c.fillStyle = css("--surface-2");
      c.strokeStyle = glow ? "rgba(255,138,31,0.45)" : css("--line-strong");
      if (glow) { c.shadowColor = "rgba(255,138,31,0.35)"; c.shadowBlur = 16; }
      c.beginPath(); c.roundRect(x - h, y - h, s, s, 12); c.fill();
      c.shadowBlur = 0; c.lineWidth = 1; c.stroke();
      c.strokeStyle = color; c.fillStyle = color; c.lineWidth = 1.6; c.lineCap = "round"; c.lineJoin = "round";
      c.translate(x, y);
      if (icon === "laptop") {
        c.beginPath(); c.roundRect(-9, -7, 18, 12, 2); c.stroke();
        c.beginPath(); c.moveTo(-12, 8); c.lineTo(12, 8); c.stroke();
      } else if (icon === "pi") {
        c.beginPath(); c.roundRect(-9, -8, 18, 16, 3); c.stroke();
        c.beginPath(); c.arc(-3.5, -1.5, 2, 0, 7); c.stroke();
        c.beginPath(); c.moveTo(2, -3); c.lineTo(6, -3); c.moveTo(2, 1); c.lineTo(6, 1); c.moveTo(-6, 4.5); c.lineTo(6, 4.5); c.stroke();
      } else if (icon === "globe") {
        c.beginPath(); c.arc(0, 0, 9, 0, 7); c.stroke();
        c.beginPath(); c.ellipse(0, 0, 4, 9, 0, 0, 7); c.stroke();
        c.beginPath(); c.moveTo(-9, 0); c.lineTo(9, 0); c.stroke();
      } else if (icon === "phone") {
        c.beginPath(); c.roundRect(-6, -10, 12, 20, 2.5); c.stroke();
        c.beginPath(); c.moveTo(-1.5, 6.5); c.lineTo(1.5, 6.5); c.stroke();
      } else if (icon === "kali") {
        c.beginPath(); c.roundRect(-10, -7, 20, 13, 2); c.stroke();
        c.beginPath(); c.moveTo(-5, -1); c.lineTo(-2, 1.5); c.lineTo(-5, 4); c.moveTo(0, 4); c.lineTo(5, 4); c.stroke();
      }
      c.restore();
    }
  }

  global.Topology = Topology;
})(window);
