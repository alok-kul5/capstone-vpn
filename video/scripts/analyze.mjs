// Tempo and section analysis of a mono s16le 11025 Hz file.
// Usage: node scripts/analyze.mjs work/mono.raw
import { readFileSync } from "node:fs";

const SR = 11025, HOP = 256;
const buf = readFileSync(process.argv[2]);
const x = new Int16Array(buf.buffer, buf.byteOffset, buf.length >> 1);

// one-pole low-pass (~150 Hz) for the kick band
const a = Math.exp(-2 * Math.PI * 150 / SR);
let lp = 0;
const nF = Math.floor(x.length / HOP);
const E = new Float64Array(nF), L = new Float64Array(nF);
for (let f = 0; f < nF; f++) {
  let e = 0, l = 0;
  for (let j = 0; j < HOP; j++) {
    const v = x[f * HOP + j] / 32768;
    lp = a * lp + (1 - a) * v;
    e += v * v; l += lp * lp;
  }
  E[f] = e / HOP; L[f] = l / HOP;
}
const fps = SR / HOP;
const nov = new Float64Array(nF);
for (let i = 1; i < nF; i++) nov[i] = Math.max(0, Math.log(L[i] + 1e-9) - Math.log(L[i - 1] + 1e-9));

// grid fit: bpm + phase maximising kick-band onsets on the beat
let best = { s: -1 };
for (let bpm = 110; bpm <= 130; bpm += 0.01) {
  const per = 60 * fps / bpm;
  for (let ph = 0; ph < per; ph += per / 32) {
    let s = 0, n = 0;
    for (let t = ph; t < nF - 1; t += per) { const t0 = Math.floor(t); s += nov[t0] + nov[t0 + 1]; n++; }
    s /= n;
    if (s > best.s) best = { s, bpm, ph: ph / fps };
  }
}
console.log(`bpm ${best.bpm.toFixed(2)} first beat ${best.ph.toFixed(3)} s`);

// loudness and kick share per bar
const bar = 4 * 60 / best.bpm;
const rows = [];
for (let t = best.ph, b = 0; t + bar < nF / fps; t += bar, b++) {
  const s = Math.floor(t * fps), e = Math.floor((t + bar) * fps);
  let es = 0, ls = 0;
  for (let i = s; i < e; i++) { es += E[i]; ls += L[i]; }
  rows.push(`${String(b).padStart(3)} ${t.toFixed(2).padStart(7)}s  ${(10 * Math.log10(es / (e - s) + 1e-12)).toFixed(1).padStart(6)} dB  low ${(ls / es).toFixed(2)}`);
}
console.log(rows.join("\n"));
