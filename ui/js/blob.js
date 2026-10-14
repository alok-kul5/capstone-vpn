/* ==========================================================================
   The hero blob: a soft, organic, layered orb drawn on one canvas.

   - Every visual parameter (colours, wobble amplitude, speed, size, glow) eases
     continuously towards the target of the current mode, so
     disconnected -> handshaking -> connected is ONE morph, never a swap.
   - Energy (0..1) comes from the REAL throughput (set by the caller); 0 when
     there's no session. More traffic -> livelier wobble.
   - Phase is integrated (phase += speed * dt), so speed changes never jump.
   - Cheap: 3 filled paths of 120 points + 2 gradients per frame; the loop pauses
     while the window is hidden and draws a single frame for reduced motion.

   const blob = new Blob(el); blob.set({mode: "idle"|"busy"|"live"|"error", energy}); blob.pulse();
   ========================================================================== */
(function (global) {
  "use strict";

  const MODES = {
    //       layer colours (back, mid, front)           glow rgba             core       amp    speed  scale
    idle:  { c: ["#2c3d62", "#33476f", "#3a5079"], glow: [120, 140, 190, 0.10], core: "#20315a", amp: 0.022, spd: 0.22, scale: 0.92 },
    busy:  { c: ["#ffe08f", "#ffc457", "#f5a524"], glow: [255, 181, 71, 0.40],  core: "#fff6e3", amp: 0.075, spd: 1.55, scale: 0.97 },
    live:  { c: ["#ffd76a", "#ffaa3a", "#ff7f1c"], glow: [255, 138, 31, 0.55],  core: "#ffffff", amp: 0.045, spd: 0.65, scale: 1.0 },
    error: { c: ["#ffb3b6", "#f47b82", "#e0414b"], glow: [224, 65, 75, 0.35],   core: "#ffffff", amp: 0.028, spd: 0.35, scale: 0.95 },
  };

  const hex = (h) => { const n = parseInt(h.slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; };
  const mix = (a, b, k) => a + (b - a) * k;

  class Blob {
    constructor(el) {
      this.el = el;
      this.canvas = document.createElement("canvas");
      this.canvas.style.cssText = "position:absolute;inset:0;width:100%;height:100%;display:block";
      if (getComputedStyle(el).position === "static") el.style.position = "relative";
      el.prepend(this.canvas);
      this.ctx = this.canvas.getContext("2d");
      this.target = { mode: "idle", energy: 0 };
      const m = MODES.idle;
      this.cur = { c: m.c.map(hex), glow: m.glow.slice(), core: hex(m.core), amp: m.amp, spd: m.spd, scale: m.scale, energy: 0 };
      this.phase = Math.random() * 100;
      this.pulses = [];
      this.last = performance.now();
      this._raf = 0;
      new ResizeObserver(() => this._resize()).observe(el);
      document.addEventListener("visibilitychange", () => this._kick());
      this._resize();
      this._kick();
    }

    set({ mode, energy }) {
      if (mode && MODES[mode]) this.target.mode = mode;
      if (typeof energy === "number" && Number.isFinite(energy)) this.target.energy = Math.max(0, Math.min(1, energy));
      this._kick();
    }
    /** rekey / connect moment: a soft ring travels out from the core */
    pulse() { this.pulses.push(performance.now()); this._kick(); }

    _resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = this.el.clientWidth, h = this.el.clientHeight;
      if (!w || !h) return;
      this.w = w; this.h = h;
      this.canvas.width = Math.round(w * dpr); this.canvas.height = Math.round(h * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this._kick();
    }
    _kick() { if (!this._raf && !document.hidden) this._raf = requestAnimationFrame((t) => this._frame(t)); }

    _frame(now) {
      this._raf = 0;
      const dt = Math.min(0.05, (now - this.last) / 1000);
      this.last = now;
      const reduced = window.Motion?.reduced;
      const m = MODES[this.target.mode];
      const snap = reduced || window.__motionSnap;                // screenshots / reduced motion: jump
      const k = snap ? 1 : 1 - Math.exp(-dt * 3.2);              // smooth, frame-rate independent
      const c = this.cur;
      for (let i = 0; i < 3; i++) { const t = hex(m.c[i]); for (let j = 0; j < 3; j++) c.c[i][j] = mix(c.c[i][j], t[j], k); }
      for (let j = 0; j < 4; j++) c.glow[j] = mix(c.glow[j], m.glow[j], k);
      const core = hex(m.core); for (let j = 0; j < 3; j++) c.core[j] = mix(c.core[j], core[j], k);
      c.energy = mix(c.energy, this.target.mode === "live" ? this.target.energy : 0, snap ? 1 : k * 0.8);
      c.amp = mix(c.amp, m.amp + c.energy * 0.07, k);
      c.spd = mix(c.spd, m.spd + c.energy * 1.5, k);
      c.scale = mix(c.scale, m.scale + c.energy * 0.04, k);
      this.phase += dt * c.spd;
      this._draw(now);
      if (!reduced) this._kick();
    }

    _draw(now) {
      const { ctx, w, h } = this;
      if (!w) return;
      const c = this.cur, p = this.phase;
      const cx = w / 2, cy = h / 2;
      const breathe = this.target.mode === "busy" ? 1 + 0.035 * Math.sin(p * 3.2) : 1 + 0.008 * Math.sin(p * 1.4);
      const R = Math.min(w, h) * 0.29 * c.scale * breathe;          // canvas is 1.4x the slot: room for the glow
      ctx.clearRect(0, 0, w, h);

      // soft outer glow
      const [gr, gg, gb, ga] = c.glow;
      const glow = ctx.createRadialGradient(cx, cy, R * 0.5, cx, cy, R * 1.55);
      glow.addColorStop(0, `rgba(${gr | 0},${gg | 0},${gb | 0},${ga})`);
      glow.addColorStop(1, `rgba(${gr | 0},${gg | 0},${gb | 0},0)`);
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, w, h);

      // three organic layers, back to front
      const layers = [
        { r: 1.0, a: 0.94, off: 0.0, rot: 0.15 },
        { r: 0.88, a: 0.97, off: 2.1, rot: -0.22 },
        { r: 0.76, a: 1.0, off: 4.2, rot: 0.3 },
      ];
      layers.forEach((L, i) => {
        const [r, g, b] = c.c[i];
        const rl = R * L.r;
        ctx.beginPath();
        const N = 120;
        for (let s = 0; s <= N; s++) {
          const th = (s / N) * Math.PI * 2;
          const wob = 0.55 * Math.sin(2 * th + p * 1.3 + L.off)
                    + 0.35 * Math.sin(3 * th - p * 0.9 + L.off * 1.7)
                    + 0.22 * Math.sin(5 * th + p * 1.7 + L.off * 0.6);
          const rr = rl * (1 + c.amp * wob);
          const a = th + p * L.rot;
          const x = cx + rr * Math.cos(a), y = cy + rr * Math.sin(a);
          s ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
        }
        ctx.closePath();
        const fill = ctx.createRadialGradient(cx - rl * 0.3, cy - rl * 0.35, rl * 0.1, cx, cy, rl * 1.1);
        fill.addColorStop(0, `rgba(${Math.min(255, r + 40) | 0},${Math.min(255, g + 40) | 0},${Math.min(255, b + 30) | 0},${L.a})`);
        fill.addColorStop(1, `rgba(${r | 0},${g | 0},${b | 0},${L.a})`);
        ctx.fillStyle = fill;
        ctx.fill();
      });

      // rekey / connect ripple
      this.pulses = this.pulses.filter((t0) => now - t0 < 1400);
      for (const t0 of this.pulses) {
        const q = (now - t0) / 1400;
        ctx.beginPath();
        ctx.arc(cx, cy, R * (0.5 + q * 0.9), 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(255,255,255,${0.55 * (1 - q)})`;
        ctx.lineWidth = 3 * (1 - q) + 0.5;
        ctx.stroke();
      }

      // the core disc (the number sits on top in HTML)
      const [cr, cg, cb] = c.core;
      ctx.save();
      ctx.shadowColor = "rgba(120,40,0,0.28)";
      ctx.shadowBlur = 24; ctx.shadowOffsetY = 8;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 0.47, 0, Math.PI * 2);
      ctx.fillStyle = `rgb(${cr | 0},${cg | 0},${cb | 0})`;
      ctx.fill();
      ctx.restore();
    }
  }

  global.Blob = Blob;
})(window);
