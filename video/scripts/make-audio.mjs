// Builds public/music/mix.wav: the music cut with filter passes, plus a
// synthesised sound-effects layer (noise bed, riser, whooshes, ticks, subs).
// Nothing is sampled; every effect is generated here.
// Usage: node scripts/make-audio.mjs <source.mp3>
import { execFileSync } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";

const SR = 48000;
const BPM = 124, BEAT = 60 / BPM, BAR = BEAT * 4;
const SONG_START = 162.84;
const S = { read: 2, built: 4, scratch: 5, riser: 6, drop: 8, shake: 9.5, keys: 11.5, seal: 13.5, guard: 15.5, app: 17.5, end: 19.5 };
const FILM_BARS = 21, TAIL = 2.4;
const DUR = FILM_BARS * BAR + TAIL;
const bar = (n) => n * BAR;
const at = (n, b = 0) => n * BAR + b * BEAT;
const N = Math.ceil(DUR * SR);

// ---- music ---------------------------------------------------------------
const raw = execFileSync("ffmpeg", ["-v", "error", "-ss", String(SONG_START), "-t", String(DUR + 0.2), "-i", process.argv[2],
  "-ac", "2", "-ar", String(SR), "-f", "s16le", "-"], { maxBuffer: 1 << 30 });
const pcm = new Int16Array(raw.buffer, raw.byteOffset, raw.length >> 1);
const ML = new Float32Array(N), MR = new Float32Array(N);
for (let i = 0; i < N && 2 * i + 1 < pcm.length; i++) { ML[i] = pcm[2 * i] / 32768; MR[i] = pcm[2 * i + 1] / 32768; }

// RBJ biquad with coefficients recomputed every 32 samples
function biquad(x, type, cutoffAt, qAt = () => 0.707) {
  const y = new Float32Array(x.length);
  let x1 = 0, x2 = 0, y1 = 0, y2 = 0, b0 = 1, b1 = 0, b2 = 0, a1 = 0, a2 = 0;
  for (let i = 0; i < x.length; i++) {
    if (i % 32 === 0) {
      const t = i / SR, fc = Math.min(SR * 0.45, Math.max(10, cutoffAt(t))), q = qAt(t);
      const w = 2 * Math.PI * fc / SR, cs = Math.cos(w), al = Math.sin(w) / (2 * q);
      let B0, B1, B2;
      if (type === "lp") { B0 = (1 - cs) / 2; B1 = 1 - cs; B2 = (1 - cs) / 2; }
      else if (type === "hp") { B0 = (1 + cs) / 2; B1 = -(1 + cs); B2 = (1 + cs) / 2; }
      else { B0 = al; B1 = 0; B2 = -al; } // band-pass
      const A0 = 1 + al;
      b0 = B0 / A0; b1 = B1 / A0; b2 = B2 / A0; a1 = -2 * cs / A0; a2 = (1 - al) / A0;
    }
    const v = b0 * x[i] + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2;
    x2 = x1; x1 = x[i]; y2 = y1; y1 = v; y[i] = v;
  }
  return y;
}
const lerp = (a, b, p) => a + (b - a) * Math.max(0, Math.min(1, p));
const expo = (a, b, p) => a * Math.pow(b / a, Math.max(0, Math.min(1, p)));

// low-pass pass: muffled "through a wall" problem, opening at the gap,
// fully open for the drop, closing again over the end card
const lpCut = (t) => {
  if (t < bar(S.built)) return expo(650, 1800, t / bar(S.built));
  if (t < bar(S.riser)) return expo(1800, 9000, (t - bar(S.built)) / BAR);
  if (t < bar(S.end) + BAR) return 20000;
  return expo(20000, 380, (t - bar(S.end) - BAR) / (DUR - bar(S.end) - BAR));
};
// high-pass pass: the build thins out before the drop
const hpCut = (t) => (t >= bar(S.riser) && t < bar(S.drop) ? expo(25, 700, (t - bar(S.riser)) / (2 * BAR)) : 18);
for (const ch of [ML, MR]) {
  const a = biquad(biquad(ch, "lp", lpCut), "lp", lpCut);
  const b = biquad(a, "hp", hpCut);
  ch.set(b);
}
// a beat of near-silence just before the drop, so the hit lands
for (let i = 0; i < N; i++) {
  const t = i / SR, d = bar(S.drop);
  const g = t > d - 0.16 && t < d ? 0.08 : t >= d && t < d + 0.01 ? (t - d) / 0.01 : 1;
  const fade = t > DUR - 1.4 ? Math.max(0, (DUR - t) / 1.4) : 1;
  ML[i] *= g * fade; MR[i] *= g * fade;
}

// ---- effects ---------------------------------------------------------------
const FL = new Float32Array(N), FR = new Float32Array(N);
let seed = 1234567;
const rand = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296) * 2 - 1;
const noise = (n) => Float32Array.from({ length: n }, rand);
const add = (sig, t0, gain = 1, pan = 0) => {
  const s = Math.floor(t0 * SR), gl = gain * Math.cos((pan + 1) * Math.PI / 4), gr = gain * Math.sin((pan + 1) * Math.PI / 4);
  for (let i = 0; i < sig.length && s + i < N; i++) if (s + i >= 0) { FL[s + i] += sig[i] * gl; FR[s + i] += sig[i] * gr; }
};
const env = (n, att, rel) => Float32Array.from({ length: n }, (_, i) => Math.min(1, i / (att * SR)) * Math.exp(-i / (rel * SR)));

// white-noise bed, darker (pink-ish), lifting in the gap and the build
{
  const w = biquad(noise(N), "lp", () => 5200);
  for (let i = 0; i < N; i++) {
    const t = i / SR;
    const lift = t >= bar(S.scratch) && t < bar(S.drop) ? lerp(1, 3.2, (t - bar(S.scratch)) / (3 * BAR)) : 1;
    const g = 0.0075 * lift * (t > DUR - 1.2 ? Math.max(0, (DUR - t) / 1.2) : 1);
    FL[i] += w[i] * g; FR[i] += w[(i + 997) % N] * g;
  }
}
// riser: band-passed noise sweeping up through the build
{
  const len = Math.floor(2 * BAR * SR);
  const r = biquad(noise(len), "bp", (t) => expo(300, 7000, t / (2 * BAR)), () => 2.2);
  for (let i = 0; i < len; i++) r[i] *= 0.55 * Math.pow(i / len, 2.2) * (i > len - 0.16 * SR ? 0 : 1);
  add(r, bar(S.riser), 1, 0);
}
// sub drop: a falling sine with a click, on the drop and on the end card
const sub = (len = 1.6) => {
  const n = Math.floor(len * SR), o = new Float32Array(n); let ph = 0;
  for (let i = 0; i < n; i++) { const t = i / SR; ph += 2 * Math.PI * (32 + 30 * Math.exp(-t * 3)) / SR; o[i] = Math.sin(ph) * Math.exp(-t * 2.2) * Math.min(1, i / 60); }
  const c = biquad(noise(Math.floor(0.03 * SR)), "bp", () => 2400, () => 1.2);
  for (let i = 0; i < c.length; i++) o[i] += c[i] * 0.5 * Math.exp(-i / (0.006 * SR));
  return o;
};
// subs go on their own bus so the effects EQ below doesn't cut them
const SUBL = new Float32Array(N);
const addSub = (sig, t0, gain) => { const s = Math.floor(t0 * SR); for (let i = 0; i < sig.length && s + i < N; i++) SUBL[s + i] += sig[i] * gain; };
addSub(sub(1.8), bar(S.drop), 0.6);
addSub(sub(1.6), bar(S.end), 0.42);
// whoosh: a filtered noise swell, panned across
const whoosh = (len = 0.5, lo = 700, hi = 4200) => {
  const n = Math.floor(len * SR);
  const w = biquad(noise(n), "bp", (t) => expo(lo, hi, t / len), () => 1.4);
  for (let i = 0; i < n; i++) { const p = i / n; w[i] *= Math.pow(Math.sin(Math.PI * p), 1.6) * 0.5; }
  return w;
};
// only three whooshes: into "So we built", out of the drop, and into the end card
for (const [n, pan] of [[S.built, -0.4], [S.shake, 0.4]]) add(whoosh(0.5, 500, 2600), bar(n) - 0.35, 0.26, pan);
add(whoosh(0.8, 350, 2000), bar(S.end) - 0.6, 0.3, 0);
// tick: a short, soft pitched click
const tick = (hz = 1600, len = 0.05) => {
  const n = Math.floor(len * SR);
  return Float32Array.from({ length: n }, (_, i) => Math.sin(2 * Math.PI * hz * i / SR) * Math.exp(-i / (0.007 * SR)) * 0.25);
};
// blip: two quick sine tones, for packets being sealed
const blip = (hz = 1100) => {
  const n = Math.floor(0.07 * SR);
  return Float32Array.from({ length: n }, (_, i) => Math.sin(2 * Math.PI * (i < n / 2 ? hz : hz * 1.5) * i / SR) * 0.08 * Math.exp(-i / (0.025 * SR)));
};
// chips in the riser, the handshake packets, the rekeys
[0, 1.33, 2.66].forEach((b, i) => add(tick(1500 + i * 200), at(S.riser, 4 + b), 0.8, -0.3 + i * 0.3));
add(blip(990), at(S.shake, 2), 1, -0.4); add(blip(1320), at(S.shake, 4), 1, 0.4);
add(tick(1900, 0.08), at(S.shake, 6), 0.9);
const rekeySpan = (bar(S.seal) - bar(S.keys) - 20 / 60) / 2;
[0, 1].forEach((k) => add(tick(1300 + 400 * k, 0.07), bar(S.keys) + 10 / 60 + rekeySpan * k, 0.9));
for (let b = 0; b < 8; b += 1) add(blip(1100 + (b % 2) * 220), at(S.seal, b), 0.6, b % 2 ? 0.3 : -0.3);
{ // the replayed packet hits the gate: a low thud
  const n = Math.floor(0.25 * SR); const o = new Float32Array(n);
  for (let i = 0; i < n; i++) o[i] = Math.sin(2 * Math.PI * 110 * i / SR) * Math.exp(-i / (0.05 * SR)) * 0.5;
  add(o, at(S.seal, 4) + 34 / 60, 1, 0.3);
}
[1, 3, 5].forEach((b, i) => add(tick(1200 + i * 200, 0.06), at(S.guard, b), 1, -0.5 + i * 0.5));
add(tick(1500, 0.06), at(S.app, 3), 1.1, -0.3); // the tap on Connect
// end chime: soft bell partials
{
  const n = Math.floor(2.6 * SR); const o = new Float32Array(n);
  for (const [hz, g] of [[880, 0.12], [1318.5, 0.07], [1760, 0.045], [2637, 0.02]]) for (let i = 0; i < n; i++) o[i] += Math.sin(2 * Math.PI * hz * i / SR) * g * Math.exp(-i / (0.9 * SR)) * Math.min(1, i / 200);
  add(o, at(S.end, 2), 1, 0);
}

// ---- effects EQ: clear the low end for the music, take the edge off the top ----
{
  const eq = (x) => biquad(biquad(biquad(x, "hp", () => 180), "lp", () => 7000), "lp", () => 7000);
  FL.set(eq(FL)); FR.set(eq(FR));
  const s = biquad(SUBL, "lp", () => 140);
  for (let i = 0; i < N; i++) { FL[i] = FL[i] * 0.7 + s[i]; FR[i] = FR[i] * 0.7 + s[i]; }
}

// ---- mix + soft limit --------------------------------------------------------
const out = Buffer.alloc(44 + N * 4);
out.write("RIFF", 0); out.writeUInt32LE(36 + N * 4, 4); out.write("WAVE", 8); out.write("fmt ", 12);
out.writeUInt32LE(16, 16); out.writeUInt16LE(1, 20); out.writeUInt16LE(2, 22); out.writeUInt32LE(SR, 24);
out.writeUInt32LE(SR * 4, 28); out.writeUInt16LE(4, 32); out.writeUInt16LE(16, 34); out.write("data", 36); out.writeUInt32LE(N * 4, 40);
let peak = 0;
for (let i = 0; i < N; i++) {
  const l = Math.tanh((ML[i] * 0.8 + FL[i]) * 0.95) * 0.9, r = Math.tanh((MR[i] * 0.8 + FR[i]) * 0.95) * 0.9;
  peak = Math.max(peak, Math.abs(l), Math.abs(r));
  out.writeInt16LE(Math.round(l * 32767), 44 + i * 4); out.writeInt16LE(Math.round(r * 32767), 46 + i * 4);
}
mkdirSync("public/music", { recursive: true });
writeFileSync("public/music/mix.wav", out);
console.log(`wrote public/music/mix.wav  ${DUR.toFixed(2)} s  peak ${(20 * Math.log10(peak)).toFixed(1)} dBFS`);
