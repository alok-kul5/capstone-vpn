/* ==========================================================================
   Motion toolkit (no dependencies). Everything runs on the compositor where
   possible (transform/opacity via the Web Animations API) for 60 fps.

   Motion.springEasing({stiffness, damping, mass}) -> {easing: "linear(...)", duration}
       Simulates a damped spring once and returns it as a CSS linear() easing,
       so any WAAPI/CSS animation can use real spring physics.
   Motion.animate(el, keyframes, opts)   WAAPI with a spring preset ("snappy"|"soft"|"bouncy")
   Motion.press(el)                      press/release physics for buttons
   Motion.stagger(els, opts)             staggered entrance (fade + rise)
   new RollNumber(el)                    odometer-style digit roll: roll.set("00:24:20")
   Motion.reduced                        true when the user prefers reduced motion
   ========================================================================== */
(function (global) {
  "use strict";

  const reducedQuery = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  const cache = new Map();

  function springEasing({ stiffness = 260, damping = 22, mass = 1 } = {}) {
    const key = `${stiffness}/${damping}/${mass}`;
    if (cache.has(key)) return cache.get(key);
    // semi-implicit Euler at 1 ms steps until settled
    let x = 0, v = 0, t = 0;
    const dt = 1 / 1000, samples = [];
    let settledFor = 0;
    while (t < 3) {
      const a = (-stiffness * (x - 1) - damping * v) / mass;
      v += a * dt; x += v * dt; t += dt;
      samples.push(x);
      settledFor = Math.abs(x - 1) < 0.001 && Math.abs(v) < 0.01 ? settledFor + dt : 0;
      if (settledFor > 0.05) break;
    }
    const n = 40, pts = [];
    for (let i = 0; i <= n; i++) {
      const idx = Math.min(samples.length - 1, Math.round((i / n) * (samples.length - 1)));
      pts.push(+samples[idx].toFixed(4));
    }
    pts[pts.length - 1] = 1;
    const res = { easing: `linear(${pts.join(", ")})`, duration: Math.round(t * 1000) };
    cache.set(key, res);
    return res;
  }

  const PRESETS = {
    snappy: { stiffness: 380, damping: 26 },
    soft: { stiffness: 170, damping: 24 },
    bouncy: { stiffness: 300, damping: 15 },
    gentle: { stiffness: 120, damping: 20 },
  };

  const Motion = {
    get reduced() { return !!(window.__motionSnap || (reducedQuery && reducedQuery.matches)); },
    springEasing,
    spring(name = "snappy") { return springEasing(PRESETS[name] || PRESETS.snappy); },

    animate(el, keyframes, { spring = "snappy", delay = 0, fill = "both", duration } = {}) {
      if (!el || !el.animate) return null;
      if (Motion.reduced) {
        const last = Array.isArray(keyframes) ? keyframes[keyframes.length - 1] : keyframes;
        return el.animate(Array.isArray(keyframes) ? [last, last] : keyframes, { duration: 1, fill });
      }
      const s = Motion.spring(spring);
      return el.animate(keyframes, { duration: duration || s.duration, easing: s.easing, delay, fill });
    },

    /** Press physics: quick squash on press, springy overshoot on release. */
    press(el, { scale = 0.94 } = {}) {
      if (!el) return;
      // Animates the independent `scale` property, so it composes with whatever
      // `transform` the element already has (e.g. a centring translate).
      let down = false, cur = 1;
      const to = (s, spring) => {
        const anim = Motion.animate(el, [{ scale: String(cur) }, { scale: String(s) }], { spring, fill: "forwards" });
        cur = s;
        return anim;
      };
      el.addEventListener("pointerdown", (e) => { if (e.button !== 0 || el.disabled) return; down = true; to(scale, "snappy"); });
      const up = () => { if (!down) return; down = false; to(1, "bouncy"); };
      el.addEventListener("pointerup", up);
      el.addEventListener("pointerleave", up);
      el.addEventListener("pointercancel", up);
    },

    /** Staggered entrance for a list of elements. */
    stagger(els, { y = 14, step = 45, spring = "soft", from = 0 } = {}) {
      Array.from(els).forEach((el, i) => {
        Motion.animate(el, [{ opacity: 0, transform: `translateY(${y}px) scale(0.98)` },
                            { opacity: 1, transform: "none" }], { spring, delay: from + i * step });
      });
    },
  };

  /* Odometer: every digit is a column 0-9 that springs to its value. */
  class RollNumber {
    constructor(el) {
      this.el = el;
      this.el.classList.add("roll");
      this.text = null;
    }
    set(text) {
      text = String(text);
      if (text === this.text) return;
      const prev = this.text;
      this.text = text;
      const sameShape = prev !== null && prev.length === text.length &&
        [...prev].every((c, i) => /\d/.test(c) === /\d/.test(text[i]));
      if (!sameShape) this._build(text);
      [...text].forEach((c, i) => {
        const col = this.cols[i];
        if (col && /\d/.test(c)) col.style.transform = `translateY(${-Number(c) * 10}%)`;
        else if (this.cells[i]) this.cells[i].textContent = c;
      });
      this.el.setAttribute("aria-label", text);
    }
    _build(text) {
      this.el.textContent = "";
      this.cols = []; this.cells = [];
      for (const c of text) {
        const cell = document.createElement("span");
        cell.className = "roll-cell";
        cell.setAttribute("aria-hidden", "true");
        if (/\d/.test(c)) {
          const col = document.createElement("span");
          col.className = "roll-col";
          col.innerHTML = "0<br>1<br>2<br>3<br>4<br>5<br>6<br>7<br>8<br>9";
          col.style.transform = `translateY(${-Number(c) * 10}%)`;
          cell.appendChild(col);
          this.cols.push(col); this.cells.push(null);
        } else {
          cell.classList.add("roll-static");
          cell.textContent = c;
          this.cols.push(null); this.cells.push(cell);
        }
        this.el.appendChild(cell);
      }
    }
  }

  global.Motion = Motion;
  global.RollNumber = RollNumber;
})(window);
