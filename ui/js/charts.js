/* ==========================================================================
   Shared UI helpers for the CapstoneVPN client and dashboard.
   - fmt.*      : formatting that returns an em dash for unknown values
   - Tween      : smooth number transitions (one rAF loop for the whole page)
   - TimeChart  : canvas line/area chart, 1..n series, crosshair + tooltip
   No dependencies; colours are read from CSS custom properties in theme.css.
   ========================================================================== */
(function (global) {
  "use strict";

  const DASH = "—";
  const isNum = (v) => typeof v === "number" && Number.isFinite(v);
  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  // ------------------------------------------------------------------ fmt
  const fmt = {
    DASH,
    isNum,
    /** bits per second from BYTES per second -> [value, unit] */
    rate(bytesPerSec) {
      if (!isNum(bytesPerSec)) return [DASH, ""];
      const bits = bytesPerSec * 8;
      if (bits >= 1e9) return [(bits / 1e9).toFixed(2), "Gbit/s"];
      if (bits >= 1e6) return [(bits / 1e6).toFixed(bits >= 1e8 ? 0 : 1), "Mbit/s"];
      if (bits >= 1e3) return [(bits / 1e3).toFixed(bits >= 1e5 ? 0 : 1), "kbit/s"];
      return [bits.toFixed(0), "bit/s"];
    },
    /** compact axis label: "24M", "800k" (bits/s) */
    rateShort(bytesPerSec) {
      if (!isNum(bytesPerSec)) return DASH;
      const b = bytesPerSec * 8, f = (x) => (x >= 10 || Number.isInteger(x) ? x.toFixed(0) : x.toFixed(1));
      if (b >= 1e9) return `${f(b / 1e9)}G`;
      if (b >= 1e6) return `${f(b / 1e6)}M`;
      if (b >= 1e3) return `${f(b / 1e3)}k`;
      return `${f(b)}`;
    },
    /** axis label with the unit: "24 Mb/s", "800 kb/s" */
    rateAxis(bytesPerSec) {
      if (!isNum(bytesPerSec)) return DASH;
      const b = bytesPerSec * 8, f = (x) => (x >= 10 || Number.isInteger(x) ? x.toFixed(0) : x.toFixed(1));
      if (b >= 1e9) return f(b / 1e9) + ' Gb/s';
      if (b >= 1e6) return f(b / 1e6) + ' Mb/s';
      if (b >= 1e3) return f(b / 1e3) + ' kb/s';
      return f(b) + ' b/s';
    },
    rateStr(bytesPerSec) { const [v, u] = fmt.rate(bytesPerSec); return u ? `${v} ${u}` : v; },
    bytes(n) {
      if (!isNum(n)) return DASH;
      const u = ["B", "KB", "MB", "GB", "TB"];
      let i = 0;
      while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
      return `${n.toFixed(i === 0 ? 0 : n >= 100 ? 0 : 1)} ${u[i]}`;
    },
    int(n) { return isNum(n) ? Math.round(n).toLocaleString("en-US") : DASH; },
    ms(n) { return isNum(n) ? (n < 10 ? n.toFixed(1) : n.toFixed(0)) : DASH; },
    /** 83 -> "1:23", 3725 -> "1:02:05" */
    clock(s) {
      if (!isNum(s) || s < 0) return DASH;
      s = Math.floor(s);
      const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
      const pad = (x) => String(x).padStart(2, "0");
      return h ? `${h}:${pad(m)}:${pad(sec)}` : `${m}:${pad(sec)}`;
    },
    /** 93 -> "1m 33s", 7300 -> "2h 1m" */
    duration(s) {
      if (!isNum(s) || s < 0) return DASH;
      s = Math.floor(s);
      if (s < 60) return `${s}s`;
      if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
      if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
      return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
    },
    time(epochSec) {
      if (!isNum(epochSec)) return DASH;
      return new Date(epochSec * 1000).toLocaleTimeString("en-GB", { hour12: false });
    },
    text(v) { return v === null || v === undefined || v === "" ? DASH : String(v); },
  };

  // ------------------------------------------------------------------ Tween
  // Animates the text of an element towards a numeric target. Unknown -> dash at once.
  const tweens = new Map();
  let tweenRaf = 0;
  function tweenStep(now) {
    tweenRaf = 0;
    for (const [el, tw] of tweens) {
      // clamp: a rAF timestamp can be slightly earlier than t0 (set() used performance.now())
      const k = Math.max(0, Math.min(1, (now - tw.t0) / tw.dur));
      const e = 1 - Math.pow(1 - k, 3);
      const v = tw.from + (tw.to - tw.from) * e;
      el.textContent = tw.format(v);
      el.__tweenValue = v;
      if (k >= 1) tweens.delete(el);
    }
    if (tweens.size) tweenRaf = requestAnimationFrame(tweenStep);
  }
  const Tween = {
    set(el, value, format, dur = 450) {
      if (!el) return;
      if (!isNum(value)) {
        tweens.delete(el);
        el.__tweenValue = undefined;
        el.textContent = DASH;
        el.classList.add("is-unknown");
        return;
      }
      el.classList.remove("is-unknown");
      if (window.Motion?.reduced) dur = 0;                  // reduced motion / screenshots: jump
      const from = isNum(el.__tweenValue) && dur > 0 ? el.__tweenValue : value;
      if (from === value) { el.textContent = format(value); el.__tweenValue = value; return; }
      tweens.set(el, { from, to: value, t0: performance.now(), dur, format });
      if (!tweenRaf) tweenRaf = requestAnimationFrame(tweenStep);
    },
  };

  // ------------------------------------------------------------------ TimeChart
  /** Round axis: a 1/2/2.5/5 x 10^n step so every gridline is a readable number. */
  function niceScale(v, lines) {
    if (!(v > 0)) return { max: 0, step: 0 };
    const raw = v / lines, p = Math.pow(10, Math.floor(Math.log10(raw)));
    const step = [1, 2, 2.5, 5, 10].map((m) => m * p).find((x) => x >= raw);
    return { max: step * Math.ceil(v / step), step };
  }

  /**
   * new TimeChart(container, {
   *   series: [{key:"rx", label:"Received", color:"--rx", fill:"--rx-fill"}, ...],
   *   window: 60,                     // seconds of history shown
   *   yFormat: (v) => "12 Mbit/s",    // axis + tooltip formatter
   *   minY: 0, gridLines: 3, axis: true, compact: false
   * })
   * chart.push(tEpochSec, {rx: number|null, tx: number|null})
   * chart.setData([{t, rx, tx}, ...])
   * null values break the line (no data is never drawn as zero).
   */
  class TimeChart {
    constructor(el, opts) {
      this.el = el;
      this.o = Object.assign({ window: 60, gridLines: 3, axis: true, compact: false, minY: 0,
                               yFormat: (v) => String(Math.round(v)) }, opts);
      this.data = [];
      this.hoverX = null;
      this.canvas = document.createElement("canvas");
      this.tip = document.createElement("div");
      this.tip.className = "chart-tip";
      el.classList.add("chart");
      el.append(this.canvas, this.tip);
      this.ctx = this.canvas.getContext("2d");
      this._raf = 0;
      this._ro = new ResizeObserver(() => this._resize());
      this._ro.observe(el);
      el.addEventListener("pointermove", (e) => {
        const r = this.canvas.getBoundingClientRect();
        this.hoverX = e.clientX - r.left;
        this.draw();
      });
      el.addEventListener("pointerleave", () => { this.hoverX = null; this.draw(); });
      this._resize();
    }
    _resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = this.el.clientWidth, h = this.el.clientHeight;
      if (!w || !h) return;
      this.w = w; this.h = h;
      this.canvas.width = Math.round(w * dpr);
      this.canvas.height = Math.round(h * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.draw();
    }
    setData(rows) { this.data = rows.slice(); this.draw(); }
    push(t, values) {
      this.data.push(Object.assign({ t }, values));
      const cutoff = t - this.o.window - 2;
      while (this.data.length && this.data[0].t < cutoff) this.data.shift();
      this.draw();
    }
    draw() {
      if (this._raf) return;
      this._raf = requestAnimationFrame(() => { this._raf = 0; this._paint(); });
    }
    _paint() {
      const { ctx, w, h, o } = this;
      if (!w) return;
      ctx.clearRect(0, 0, w, h);
      const padL = o.axis ? 2 : 0, padR = o.axis ? (o.axisWidth || 62) : 0;
      const padT = o.compact ? 4 : 10, padB = o.axis ? 20 : 4;
      const pw = w - padL - padR, ph = h - padT - padB;
      const now = this.data.length ? this.data[this.data.length - 1].t : Date.now() / 1000;
      // growWindow: until `window` seconds of real samples exist, the x-axis spans only the
      // data we have (min 10 s), so a fresh chart never shows one lonely spike at the edge
      let span = o.window;
      if (o.growWindow && this.data.length) span = Math.min(o.window, Math.max(10, now - this.data[0].t));
      const t0 = now - span;
      let maxV = o.minY;
      for (const row of this.data) for (const s of o.series) if (isNum(row[s.key])) maxV = Math.max(maxV, row[s.key]);
      const sc = niceScale(maxV * 1.05, o.gridLines);
      const hasData = sc.max > 0;
      const yMax = hasData ? sc.max : 1;
      const X = (t) => padL + ((t - t0) / span) * pw;
      const Y = (v) => padT + ph - (v / yMax) * ph;

      // grid + y axis labels (recessive)
      ctx.font = `500 10.5px ${css("--font-mono") || "monospace"}`;
      ctx.textBaseline = "middle";
      const nLines = hasData ? Math.round(yMax / sc.step) : o.gridLines;
      for (let i = 0; i <= nLines; i++) {
        const v = (yMax / nLines) * i, y = Math.round(Y(v)) + 0.5;
        ctx.strokeStyle = i === 0 ? css("--line-strong") : css("--line");
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + pw, y); ctx.stroke();
        // no data -> no scale labels (an axis of nothing would be a made-up number)
        if (o.axis && i > 0 && hasData) { ctx.fillStyle = css("--ink-3"); ctx.fillText((o.axisFormat || o.yFormat)(v), padL + pw + 10, y); }
      }
      if (o.axis) {
        ctx.fillStyle = css("--ink-3");
        ctx.textBaseline = "alphabetic";
        ctx.fillText(`-${Math.round(span)}s`, padL, h - 4);
        const nowLabel = "now";
        ctx.fillText(nowLabel, padL + pw - ctx.measureText(nowLabel).width, h - 4);
      }

      // series: fill then 2px line; null breaks the path
      for (const s of o.series) {
        const color = css(s.color), fill = s.fill ? css(s.fill) : null;
        const segs = [];
        let cur = [];
        for (const row of this.data) {
          if (row.t < t0 - 1) continue;
          if (isNum(row[s.key])) cur.push([X(row.t), Y(row[s.key])]);
          else if (cur.length) { segs.push(cur); cur = []; }
        }
        if (cur.length) segs.push(cur);
        for (const pts of segs) {
          if (fill && pts.length > 1) {
            const g = ctx.createLinearGradient(0, padT, 0, padT + ph);
            g.addColorStop(0, fill);
            // fade to the SAME colour at alpha 0 (fading to transparent black greys the fill)
            g.addColorStop(1, fill.replace(/rgba?\(([^,]+),([^,]+),([^,)]+)(,[^)]*)?\)/, "rgba($1,$2,$3,0)"));
            ctx.fillStyle = g;
            ctx.beginPath(); ctx.moveTo(pts[0][0], padT + ph);
            for (const [x, y] of pts) ctx.lineTo(x, y);
            ctx.lineTo(pts[pts.length - 1][0], padT + ph); ctx.closePath(); ctx.fill();
          }
          ctx.save();
          if (o.glow) { ctx.shadowColor = color; ctx.shadowBlur = 8; }      // soft glow on the line only
          ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.lineJoin = "round"; ctx.lineCap = "round";
          ctx.beginPath();
          pts.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
          ctx.stroke();
          ctx.restore();
        }
        // live end-point marker with a surface ring
        const last = segs.length ? segs[segs.length - 1].at(-1) : null;
        if (last && !o.compact) {
          ctx.fillStyle = css("--surface-1"); ctx.beginPath(); ctx.arc(last[0], last[1], 5, 0, 7); ctx.fill();
          ctx.fillStyle = color; ctx.beginPath(); ctx.arc(last[0], last[1], 3, 0, 7); ctx.fill();
        }
      }

      // hover: crosshair + tooltip on the nearest sample
      this.tip.classList.remove("show");
      if (this.hoverX === null || !this.data.length) return;
      let best = null, bestD = Infinity;
      for (const row of this.data) {
        if (row.t < t0) continue;
        const d = Math.abs(X(row.t) - this.hoverX);
        if (d < bestD) { bestD = d; best = row; }
      }
      if (!best || bestD > 24) return;
      const x = Math.round(X(best.t)) + 0.5;
      ctx.strokeStyle = css("--line-strong"); ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]); ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + ph); ctx.stroke(); ctx.setLineDash([]);
      for (const s of o.series) {
        if (!isNum(best[s.key])) continue;
        ctx.fillStyle = css("--surface-1"); ctx.beginPath(); ctx.arc(x, Y(best[s.key]), 5, 0, 7); ctx.fill();
        ctx.fillStyle = css(s.color); ctx.beginPath(); ctx.arc(x, Y(best[s.key]), 3.2, 0, 7); ctx.fill();
      }
      const ago = Math.max(0, Math.round(now - best.t));
      this.tip.innerHTML = `<div class="t">${ago ? `${ago}s ago` : "now"}</div>` + o.series.map((s) =>
        `<div class="row"><span><i class="sw" style="background:${css(s.color)}"></i>${s.label}</span>` +
        `<span class="v">${isNum(best[s.key]) ? o.yFormat(best[s.key]) : DASH}</span></div>`).join("");
      const tw = this.tip.offsetWidth || 140;
      const left = x + 14 + tw > w ? x - 14 - tw : x + 14;
      this.tip.style.left = `${left}px`;
      this.tip.style.top = `${padT}px`;
      this.tip.classList.add("show");
    }
  }

  global.UI = { fmt, Tween, TimeChart, css };
})(window);
