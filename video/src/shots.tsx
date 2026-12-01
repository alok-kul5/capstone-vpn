// Every shot of the film, in play order. Frames are absolute (film clock).
// Rule for every scene change: nothing pops and nothing snaps. Content that
// belongs to the hero shape is pinned to it (OnHero) and grows or shrinks
// with it; everything else enters and leaves on its own soft curve.
import React from "react";
import { AbsoluteFill, interpolate } from "remotion";
import { useFrame } from "./clock";
import { C, F, Line, words, prog, ease, envelope, Mark, rnd } from "./lib";
import { Orb, OrbDefs } from "./world";
import { bar, at, BEAT, S } from "./timing";

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;
const lerp = (a: number, b: number, p: number) => a + (b - a) * p;

/** A shot visible in [a, b) with optional soft fades at either end (no scaling, so pinned content stays pinned). */
const Shot: React.FC<{ a: number; b: number; children: React.ReactNode; fadeIn?: number; fadeOut?: number }> = ({ a, b, children, fadeIn = 0, fadeOut = 0 }) => {
  const f = useFrame();
  if (f < a || f >= b) return null;
  const o = (fadeIn ? prog(f, a, a + fadeIn, ease.sym) : 1) * (fadeOut ? 1 - prog(f, b - fadeOut, b, ease.sym) : 1);
  return <AbsoluteFill style={{ opacity: o }}>{children}</AbsoluteFill>;
};

const Caption: React.FC<{ text: string; start: number; out: number; step?: number; y?: number; size?: number; dark?: boolean }> = ({ text, start, out, step = 4, y = 150, size = 84, dark = false }) => (
  <div style={{ position: "absolute", left: 160, right: 160, top: y }}>
    <Line words={words(text, start, step)} out={out} size={size} color={dark ? C.navy1 : C.cream0} accent={dark ? C.burnt : C.orange} />
  </div>
);

const Mono: React.FC<{ children: React.ReactNode; style?: React.CSSProperties }> = ({ children, style }) => (
  <div style={{ fontFamily: F.mono, fontSize: 22, letterSpacing: "0.02em", ...style }}>{children}</div>
);

/* ----------------------------------------------------------------------------
   Path helpers: sample a chain of cubic Béziers once, then walk it by length.
   ------------------------------------------------------------------------- */
type Pt = [number, number];
type Path = { pts: Pt[]; len: number[]; total: number };
const samplePath = (segs: number[][], n = 60): Path => {
  const pts: Pt[] = [];
  for (const [x0, y0, x1, y1, x2, y2, x3, y3] of segs) {
    for (let i = pts.length ? 1 : 0; i <= n; i++) {
      const t = i / n, u = 1 - t;
      pts.push([u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3, u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3]);
    }
  }
  const len = [0];
  for (let i = 1; i < pts.length; i++) len.push(len[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]));
  return { pts, len, total: len[len.length - 1] };
};
const pointAt = (p: Path, u: number): Pt => {
  const d = Math.max(0, Math.min(1, u)) * p.total;
  let i = 1;
  while (i < p.len.length - 1 && p.len[i] < d) i++;
  const k = (d - p.len[i - 1]) / (p.len[i] - p.len[i - 1] || 1);
  return [p.pts[i - 1][0] + (p.pts[i][0] - p.pts[i - 1][0]) * k, p.pts[i - 1][1] + (p.pts[i][1] - p.pts[i - 1][1]) * k];
};
/** The part of a sampled path between fractions u0 and u1 of its length (exact ends, so drawing is continuous). */
const subPath = (p: Path, u0: number, u1: number): Pt[] => {
  if (u1 - u0 < 0.0005) return [pointAt(p, u0), pointAt(p, u0 + 0.0005)];
  const d0 = u0 * p.total, d1 = u1 * p.total;
  return [pointAt(p, u0), ...p.pts.filter((_, i) => p.len[i] > d0 && p.len[i] < d1), pointAt(p, u1)];
};
const toD = (pts: Pt[]) => pts.map((q, i) => `${i ? "L" : "M"}${q[0].toFixed(2)},${q[1].toFixed(2)}`).join("");

/* ----------------------------------------------------------------------------
   The hero shape: one rounded rectangle that carries the film from shot to
   shot. The logo's navy tile grows into the handshake card, the card closes
   into the rekey disc, the disc drops into the gate pillar, the pillar opens
   into the middle cream card, and that card becomes the Windows app window.
   ------------------------------------------------------------------------- */
type Box = { x: number; y: number; w: number; h: number; r: number; cream: number };
// MARK is exactly the tile of the title's <Mark size={150}> (its rect is 30/32 of the svg, inset 1/32)
const MARK: Box = { x: 425, y: 470, w: 140.625, h: 140.625, r: 46.875, cream: 0 };
const CARD: Box = { x: 370, y: 360, w: 1180, h: 520, r: 52, cream: 0 };
const DISC: Box = { x: 754, y: 434, w: 412, h: 412, r: 206, cream: 0 };
const PILLAR: Box = { x: 942, y: 470, w: 36, h: 270, r: 18, cream: 0 };
const MID: Box = { x: 710, y: 330, w: 500, h: 470, r: 40, cream: 1 };
const WIN: Box = { x: 230, y: 210, w: 860, h: 700, r: 22, cream: 1 };
const KEYS: [number, Box][] = [
  [bar(S.shake) - 12, MARK], [bar(S.shake) + 20, CARD],
  [bar(S.keys) - 10, CARD], [bar(S.keys) + 20, DISC],
  [bar(S.seal) - 10, DISC], [bar(S.seal) + 18, PILLAR],
  [bar(S.guard) - 10, PILLAR], [bar(S.guard) + 20, MID],
  [bar(S.app) - 10, MID], [bar(S.app) + 22, WIN],
];

const heroBox = (f: number): Box => {
  let i = 0;
  while (i < KEYS.length - 2 && f > KEYS[i + 1][0]) i++;
  const [fa, A] = KEYS[i], [fb, B] = KEYS[i + 1];
  const p = prog(f, fa, fb, ease.inOut);
  const m = (k: keyof Box) => lerp(A[k], B[k], p);
  const w = m("w"), h = m("h");
  return { x: m("x"), y: m("y"), w, h, r: Math.min(m("r"), w / 2, h / 2), cream: m("cream") };
};

/** The dive into the laptop's orb that hands over to the end card: a zoom that is even in log space. */
const DIVE_ORIGIN = "660px 586.25px";
const diveP = (f: number) => prog(f, bar(S.end) - 40, bar(S.end), ease.sym);
const diveZ = (f: number) => Math.pow(40, diveP(f));

/** Lays children out in key box `k` and keeps them pinned to the hero as it morphs (uniform scale, clipped to it). */
const OnHero: React.FC<{ k: Box; o: number; children: React.ReactNode }> = ({ k, o, children }) => {
  const f = useFrame();
  if (o <= 0.001) return null;
  const h = heroBox(f);
  const s = Math.min(h.w / k.w, h.h / k.h);
  return (
    <div style={{ position: "absolute", left: h.x, top: h.y, width: h.w, height: h.h, borderRadius: h.r, overflow: "hidden", opacity: o }}>
      <div style={{ position: "absolute", left: (h.w - k.w * s) / 2, top: (h.h - k.h * s) / 2, width: k.w, height: k.h,
        transform: `scale(${s.toFixed(5)})`, transformOrigin: "0 0" }}>{children}</div>
    </div>
  );
};

const Hero: React.FC = () => {
  const f = useFrame();
  if (f < KEYS[0][0] || f > bar(S.end) + 2) return null;
  const b = heroBox(f);
  return (
    <AbsoluteFill style={{ transformOrigin: DIVE_ORIGIN, transform: `scale(${diveZ(f).toFixed(5)})` }}>
      <div style={{ position: "absolute", left: b.x, top: b.y, width: b.w, height: b.h, borderRadius: b.r, overflow: "hidden",
        boxShadow: `0 ${40 + 10 * b.cream}px 80px -36px rgba(${b.cream > 0.5 ? "150,60,0,.55" : "60,20,20,.75"}), 0 10px 26px -12px rgba(40,20,40,.35)` }}>
        <div style={{ position: "absolute", inset: 0, background: `linear-gradient(180deg, ${C.navy2}, ${C.navy0})` }} />
        {/* navy to cream is a wipe from the bottom, never a grey crossfade */}
        {b.cream > 0.0005 && <div style={{ position: "absolute", inset: 0, background: C.cream0, clipPath: `inset(${((1 - b.cream) * 100).toFixed(3)}% 0 0 0)` }} />}
      </div>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   1–4. The open internet (night): one route, read at every hop
   ------------------------------------------------------------------------- */
const ROUTE = samplePath([
  [240, 660, 440, 660, 440, 560, 640, 560],
  [640, 560, 820, 560, 820, 700, 1000, 700],
  [1000, 700, 1180, 700, 1160, 560, 1340, 560],
  [1340, 560, 1520, 560, 1490, 660, 1690, 660],
]);
const HOPS = [{ x: 640, y: 560, name: "café Wi-Fi" }, { x: 1000, y: 700, name: "ISP" }, { x: 1340, y: 560, name: "router" }];
const HOP_U = HOPS.map((h) => {
  let best = 0, bd = 1e9;
  ROUTE.pts.forEach((q, i) => { const d = Math.hypot(q[0] - h.x, q[1] - h.y); if (d < bd) { bd = d; best = ROUTE.len[i] / ROUTE.total; } });
  return best;
});
const PACKETS = ["GET /login", "pass=sunrise42", "cookie: sid=91a"];
const PERIOD = 5.4; // seconds for a packet to cross
const packetU = (k: number, t: number) => ((t - 0.4 - k * 1.8) / PERIOD) % 1;

/** The spark: the point the route becomes, and the two heads that draw the tunnel. One look everywhere. */
const SPARK_R = 9;
const Spark: React.FC<{ x: number; y: number; o?: number }> = ({ x, y, o = 1 }) => (
  <g opacity={o}>
    <circle cx={x} cy={y} r={SPARK_R * 3.2} fill="url(#sparkGlow)" />
    <circle cx={x} cy={y} r={SPARK_R} fill="#fff1c4" />
  </g>
);
const SparkDefs: React.FC = () => (
  <defs>
    <radialGradient id="sparkGlow">
      <stop offset="0" stopColor="#ffd451" stopOpacity="0.85" />
      <stop offset="0.45" stopColor="#ffb43a" stopOpacity="0.35" />
      <stop offset="1" stopColor="#ff9330" stopOpacity="0" />
    </radialGradient>
  </defs>
);
const SPARK_AT: Pt = [960, 660];

const Server: React.FC<{ x: number; y: number; color?: string }> = ({ x, y, color = C.cream0 }) => (
  <g transform={`translate(${x},${y})`} fill="none" stroke={color} strokeWidth={4} strokeLinejoin="round">
    {[-38, -6, 26].map((yy) => <rect key={yy} x={-54} y={yy} width={108} height={26} rx={7} />)}
    {[-25, 7, 39].map((yy) => <circle key={yy} cx={34} cy={yy} r={3} fill={color} stroke="none" />)}
  </g>
);

const Route: React.FC = () => {
  const f = useFrame();
  const t = f / 60;
  const draw = prog(f, 4, 52, ease.inOut);
  const reading = f >= bar(S.read);
  // bar 4: the hops drop away and the route pulls straight; then it shrinks to the spark
  const clear = prog(f, bar(S.built), at(S.built, 2), ease.inOut);
  const flat = prog(f, at(S.built, 0.5), at(S.built, 2.5), ease.inOut);
  const shrink = prog(f, at(S.built, 2), at(S.scratch, 1.5), ease.inOut);
  const kx = 1 - shrink * 0.996;
  const pts: Pt[] = subPath(ROUTE, 0, draw).map(([x, y]) => [960 + (x - 960) * kx, y + (660 - y) * flat]);
  const ends = 1 - clear;
  const dash = Math.max(0.0001, kx); // dashes shrink with the line, so they never crawl
  return (
    <svg width="1920" height="1080" style={{ position: "absolute" }}>
      <SparkDefs />
      {/* the route */}
      {shrink < 0.999 && <path d={toD(pts)} fill="none" stroke={C.nv2} strokeOpacity={0.55 - shrink * 0.25} strokeWidth={3} strokeDasharray={`${3 * dash} ${12 * dash}`} strokeLinecap="round" />}
      {/* the spark the route becomes (from here the tunnel's heads take over at exactly this spot) */}
      {f < bar(S.riser) && <Spark x={SPARK_AT[0]} y={SPARK_AT[1]} o={prog(f, at(S.built, 3), at(S.scratch, 1.5), ease.sym)} />}
      {/* ends */}
      <g opacity={prog(f, 8, 30, ease.sym) * ends} transform={`translate(0 ${clear * 30})`}>
        <Laptop x={240} y={600} s={0.62} />
        <text x={240} y={712} textAnchor="middle" fontFamily={F.body} fontSize={26} fill={C.nv2}>you</text>
        <Server x={1690} y={598} />
        <text x={1690} y={712} textAnchor="middle" fontFamily={F.body} fontSize={26} fill={C.nv2}>a website</text>
      </g>
      {/* hops: they start watching once the caption says so */}
      {HOPS.map((h, i) => {
        const pop = prog(f, 16 + i * 8, 40 + i * 8);
        const gone = prog(f, bar(S.built) + i * 4, bar(S.built) + 18 + i * 4, ease.in);
        const watch = prog(f, bar(S.read) + i * 6, bar(S.read) + 20 + i * 6, ease.sym);
        // the packet that most recently crossed this hop (after reading began)
        let last = -1, lastAt = -1;
        PACKETS.forEach((_, k) => {
          const u = packetU(k, t);
          const crossed = u >= HOP_U[i] && u < HOP_U[i] + 0.5;
          const when = t - ((u - HOP_U[i]) * PERIOD);
          if (reading && crossed && when * 60 >= bar(S.read) && when > lastAt) { last = k; lastAt = when; }
        });
        const chipIn = last >= 0 ? prog(f, lastAt * 60, lastAt * 60 + 16) : 0;
        const s = pop * (1 - gone);
        return (
          <g key={h.name} transform={`translate(${h.x} ${h.y}) scale(${0.7 + 0.3 * s})`} opacity={s}>
            <circle r={22 + watch * 6 * (0.5 + 0.5 * Math.sin(t * 6 + i))} fill="none" stroke={C.orange} strokeOpacity={watch * 0.35} strokeWidth={2} />
            <circle r={16} fill={C.navy0} stroke={C.nv2} strokeWidth={3} />
            <circle r={16} fill="none" stroke={C.orange} strokeWidth={3} opacity={watch} />
            <circle r={5} fill={C.nv2} />
            <circle r={5} fill={C.sun2} opacity={watch} />
            <text y={h.y > 600 ? 60 : -40} textAnchor="middle" fontFamily={F.body} fontSize={26} fill={C.nv2}>{h.name}</text>
            {last >= 0 && (
              <g opacity={chipIn} transform={`translate(0 ${(h.y > 600 ? 1 : -1) * (134 - (1 - chipIn) * 20)})`}>
                <line x1={0} y1={h.y > 600 ? -60 : 60} x2={0} y2={h.y > 600 ? -26 : 26} stroke={C.orange} strokeWidth={2} strokeDasharray="4 5" />
                <rect x={-(PACKETS[last].length * 8.6 + 22)} y={-24} width={PACKETS[last].length * 17.2 + 44} height={48} rx={12} fill="rgba(255,138,31,.16)" stroke={C.orange} strokeWidth={1.5} />
                <text y={9} textAnchor="middle" fontFamily={F.mono} fontSize={28} fill={C.sun1}>{PACKETS[last]}</text>
              </g>
            )}
          </g>
        );
      })}
      {/* packets riding the route, in plain text */}
      {PACKETS.map((label, k) => {
        const u = packetU(k, t);
        if (u < 0 || draw < 1 || f > bar(S.built) + 12) return null;
        const [x, y] = pointAt(ROUTE, u);
        const w = label.length * 17.2 + 40;
        const o = Math.min(1, u * 14, (1 - u) * 14) * (1 - prog(f, bar(S.built) - 4, bar(S.built) + 10, ease.sym));
        return (
          <g key={label} transform={`translate(${x.toFixed(2)} ${y.toFixed(2)})`} opacity={o}>
            <rect x={-w / 2} y={-23} width={w} height={46} rx={23} fill="rgba(14,24,48,.92)" stroke="rgba(255,255,255,.28)" strokeWidth={1.5} />
            <text y={9} textAnchor="middle" fontFamily={F.mono} fontSize={27} fill={C.cream0}>{label}</text>
          </g>
        );
      })}
    </svg>
  );
};

/** The spark's ripples during "From scratch.": each one finishes before the tunnel starts, so none is cut off. */
const Ripples: React.FC = () => {
  const f = useFrame();
  const a = at(S.scratch, 0.5), end = bar(S.riser);
  if (f < a || f > end) return null;
  return (
    <svg width="1920" height="1080" style={{ position: "absolute" }}>
      {[0, 1, 2, 3, 4].map((k) => {
        const t0 = at(S.scratch, 0.5 + k * 0.5), t1 = Math.min(t0 + 64, end);
        const p = prog(f, t0, t0 + 64, ease.out), fade = 1 - prog(f, t0, t1, ease.sym);
        return f >= t0 && f < t1 ? <circle key={k} cx={SPARK_AT[0]} cy={SPARK_AT[1]} r={SPARK_R + p * 170} fill="none" stroke={C.sun2} strokeOpacity={fade * 0.45} strokeWidth={2} /> : null;
      })}
    </svg>
  );
};

/* ----------------------------------------------------------------------------
   5. The tunnel: the spark splits in two and the halves draw the tube (riser)
   ------------------------------------------------------------------------- */
const Laptop: React.FC<{ x: number; y: number; s?: number; color?: string }> = ({ x, y, s = 1, color = C.cream0 }) => (
  <g transform={`translate(${x},${y}) scale(${s})`} fill="none" stroke={color} strokeWidth={4} strokeLinejoin="round">
    <rect x={-62} y={-48} width={124} height={80} rx={10} />
    <path d="M-86 40 H86 L74 52 H-74 Z" />
  </g>
);
const Board: React.FC<{ x: number; y: number; s?: number; color?: string }> = ({ x, y, s = 1, color = C.cream0 }) => (
  <g transform={`translate(${x},${y}) scale(${s})`} fill="none" stroke={color} strokeWidth={4} strokeLinejoin="round">
    <rect x={-80} y={-52} width={160} height={104} rx={12} />
    <rect x={-30} y={-22} width={44} height={44} rx={6} />
    {[-60, -45, -30, -15, 0, 15, 30, 45, 60].map((px) => <circle key={px} cx={px} cy={-40} r={3} fill={color} stroke="none" />)}
    <rect x={36} y={-10} width={30} height={34} rx={4} />
  </g>
);

const TUBE = samplePath([[490, 640, 760, 640, 760, 600, 960, 600], [960, 600, 1160, 600, 1160, 640, 1430, 640]]);

const Tunnel: React.FC = () => {
  const f = useFrame();
  const t = f / 60;
  const a = bar(S.riser), d = bar(S.drop);
  // the spark splits: two heads travel apart along the tube, drawing it, while it lifts 60 px into place
  const open = prog(f, a, a + 46, ease.inOut);
  const thick = prog(f, a + 2, a + 30, ease.out); // the tube swells from the spark's own size
  const glow = prog(f, at(S.riser, 2), d, ease.sym);
  // the last two beats: the tube draws back into one point, which the drop opens into the sun
  const col = prog(f, at(S.riser, 6), d, ease.in);
  const fade = 1 - prog(f, at(S.riser, 6), at(S.riser, 7.2), ease.sym);
  const core = prog(f, at(S.riser, 6.4), d, ease.in) * (1 - prog(f, d, d + 18, ease.sym));
  const half = 0.5 * open * (1 - col);
  const u0 = 0.5 - half, u1 = 0.5 + half;
  const D = toD(subPath(TUBE, u0, u1));
  const [hx0, hy0] = pointAt(TUBE, u0), [hx1, hy1] = pointAt(TUBE, u1);
  const dy = 60 * (1 - open) - 60 * col; // starts on the spark (y 660), ends on the core (y 540)
  const k = thick * (1 - col);
  const wall = 2 * SPARK_R + 32 * k;
  // each device appears as its head arrives, and the head hands over to it
  const dev = prog(f, a + 28, a + 50, ease.out);
  const heads = Math.max(1 - prog(f, a + 32, a + 48, ease.sym), prog(f, at(S.riser, 6), at(S.riser, 6.5), ease.sym)) * (1 - core);
  const chips = ["X25519", "ChaCha20-Poly1305", "HKDF-SHA256"];
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <SparkDefs />
        <defs>
          <radialGradient id="core">
            <stop offset="0" stopColor="#fff6dc" />
            <stop offset="0.35" stopColor="#ffd451" stopOpacity="0.9" />
            <stop offset="1" stopColor="#ff9330" stopOpacity="0" />
          </radialGradient>
        </defs>
        {col < 1 && f < d && (
          <g transform={`translate(0 ${dy.toFixed(3)})`}>
            {/* outer bloom */}
            <path d={D} fill="none" stroke={C.orange} strokeOpacity={(0.1 + glow * 0.12) * k} strokeWidth={30 + 80 * k} strokeLinecap="round" style={{ filter: "blur(22px)" }} />
            {/* the tube: two fine gold walls around a dark core (the core only opens once the tube is wide enough) */}
            <path d={D} fill="none" stroke="rgba(255,212,81,.75)" strokeWidth={wall} strokeLinecap="round" />
            <path d={D} fill="none" stroke="#0f1a33" strokeWidth={(wall - 4) * k} strokeLinecap="round" />
            <path d={D} fill="none" stroke={C.orange} strokeOpacity={0.12 + glow * 0.1} strokeWidth={(wall - 4) * k} strokeLinecap="round" />
            {/* light running through it */}
            <path d={D} fill="none" stroke="#ffd98a" strokeOpacity={0.55 * k} strokeWidth={14} strokeLinecap="round"
              strokeDasharray="90 300" strokeDashoffset={-t * 520} style={{ filter: "blur(4px)" }} />
            {/* sealed packets travelling inside */}
            {[0, 1, 2, 3].map((i) => {
              const u = (t * 0.32 + i / 4) % 1;
              if (u < u0 + 0.03 || u > u1 - 0.03) return null; // only inside the drawn part
              const [x, y] = pointAt(TUBE, u);
              const o = Math.min(1, (u - u0 - 0.03) * 12, (u1 - 0.03 - u) * 12);
              return (
                <g key={i} transform={`translate(${x.toFixed(2)} ${y.toFixed(2)})`} opacity={o * dev * fade}>
                  <rect x={-22} y={-13} width={44} height={26} rx={13} fill={C.orange} />
                  <rect x={-8} y={-5} width={13} height={11} rx={2.5} fill={C.cream0} />
                  <path d="M-5 -5 v-3 a3.5 3.5 0 0 1 7 0 v3" stroke={C.cream0} strokeWidth={2.4} fill="none" />
                </g>
              );
            })}
            {/* the two heads: the spark, split */}
            {heads > 0.001 && <><Spark x={hx0} y={hy0} o={heads} /><Spark x={hx1} y={hy1} o={heads} /></>}
          </g>
        )}
        <g opacity={dev * fade} transform={`translate(360 640) scale(${0.86 + 0.14 * dev}) translate(-360 -640)`}><Laptop x={360} y={640} /></g>
        <g opacity={dev * fade} transform={`translate(1560 640) scale(${0.86 + 0.14 * dev}) translate(-1560 -640)`}><Board x={1560} y={640} /></g>
        {core > 0.001 && <circle cx={960} cy={540} r={20 + prog(f, at(S.riser, 6.4), d + 18, ease.out) * 190} fill="url(#core)" opacity={core} />}
      </svg>
      <Mono style={{ position: "absolute", left: 220, width: 280, top: 720, textAlign: "center", color: C.nv2, fontSize: 26, opacity: prog(f, a + 36, a + 56, ease.sym) * fade }}>your device</Mono>
      <Mono style={{ position: "absolute", left: 1400, width: 320, top: 720, textAlign: "center", color: C.nv2, fontSize: 26, opacity: prog(f, a + 36, a + 56, ease.sym) * fade }}>Raspberry Pi gateway</Mono>
      <div style={{ position: "absolute", top: 830, left: 0, right: 0, display: "flex", justifyContent: "center", gap: 22, opacity: fade }}>
        {chips.map((c, i) => {
          const e = envelope(f, at(S.riser, 4 + i * 1.33), d + 30, 16);
          return (
            <div key={c} style={{ opacity: e.v, transform: `translateY(${e.rise.toFixed(3)}px)`,
              fontFamily: F.mono, fontSize: 30, color: C.sun1, padding: "14px 26px", borderRadius: 999,
              border: "1.5px solid rgba(255,180,58,.55)", background: "rgba(255,138,31,.10)" }}>{c}</div>
          );
        })}
      </div>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   6. The drop: sunrise, mark, name
   ------------------------------------------------------------------------- */
const NAME_W = 895; // "CapstoneVPN" at Outfit 700 / 150 px / -0.04em
const Reveal: React.FC = () => {
  const f = useFrame();
  const d = bar(S.drop), e = bar(S.shake);
  const t = f / 60;
  // the point the tunnel collapsed into opens out into the sun
  const grow = prog(f, d - 2, d + 46);
  const rise = prog(f, d + 2, d + 24, ease.out); // the tile grows out of the sun's core, centred
  const slide = prog(f, d + 22, d + 52, ease.inOut); // then moves to its place beside the name
  const reveal = prog(f, d + 24, d + 56, ease.inOut) * (1 - prog(f, e - 30, e - 12, ease.inOut)); // the name slides out from behind the tile, and back in before the tile grows
  const tile = 1 - prog(f, e - 12, e - 2, ease.sym); // the hero (same box, underneath) takes over from here
  const orb = 1 - prog(f, e - 14, e + 6, ease.sym);
  const tag = envelope(f, at(S.drop, 2), e - 24, 16, 12);
  const tileX = 420.3125, tileY = 465.3125; // svg box of the tile at its final place (MARK + inset)
  const nameX = tileX + 150 + 34 - (NAME_W + 130) * (1 - reveal); // starts fully hidden behind the tile
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute", opacity: orb }}>
        <OrbDefs />
        <Orb cx={960} cy={540} r={50 + 250 * grow} t={t * 1.4} glow={0.9} />
      </svg>
      {/* the name sits behind the tile and is clipped at the tile's middle, so it slides out from under it */}
      <div style={{ position: "absolute", left: tileX + 75 + 465 * (1 - slide), top: 0, right: 0, height: 1080, overflow: "hidden", opacity: tile }}>
        <div style={{ position: "absolute", left: nameX - (tileX + 75), top: 540 - 95, height: 190, display: "flex", alignItems: "center",
          fontFamily: F.display, fontWeight: 700, fontSize: 150, letterSpacing: "-0.04em", color: C.navy1, whiteSpace: "nowrap" }}>CapstoneVPN</div>
      </div>
      <div style={{ position: "absolute", left: tileX + 465 * (1 - slide), top: tileY, width: 150, height: 150,
        transform: `scale(${rise.toFixed(5)})`, opacity: Math.min(1, rise * 3) * tile }}>
        <Mark size={150} draw={prog(f, d + 6, d + 34, ease.inOut)} glow={18} />
      </div>
      <div style={{ position: "absolute", top: 690, left: 0, right: 0, textAlign: "center", fontFamily: F.body, fontWeight: 500, fontSize: 38,
        color: C.navy2, opacity: tag.v, transform: `translateY(${(tag.rise + tag.lift).toFixed(3)}px)` }}>
        A Layer-3 VPN with its own protocol
      </div>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   7. The handshake, on the navy card
   ------------------------------------------------------------------------- */
const Handshake: React.FC = () => {
  const f = useFrame();
  const a = bar(S.shake);
  const p1 = prog(f, at(S.shake, 2), at(S.shake, 3.4), ease.inOut);
  const p2 = prog(f, at(S.shake, 4), at(S.shake, 5.4), ease.inOut);
  const up = prog(f, at(S.shake, 6), at(S.shake, 6.6), ease.out);
  const o = prog(f, a + 4, a + 22, ease.sym) * (1 - prog(f, bar(S.keys) - 10, bar(S.keys) + 4, ease.sym));
  const L = 230, R = 1180 - 230, Y = 290;
  const pkt = (p: number, dir: 1 | -1, label: string) => {
    if (p <= 0 || p >= 1) return null;
    const x = dir === 1 ? L + (R - L) * p : R - (R - L) * p;
    const y = Y - Math.sin(p * Math.PI) * 70;
    const vis = Math.min(1, p * 8, (1 - p) * 8);
    return (
      <g transform={`translate(${x.toFixed(2)},${y.toFixed(2)})`} opacity={vis}>
        <rect x={-14} y={-14} width={28} height={28} rx={8} fill={dir === 1 ? C.sun2 : "#9fd6e8"} />
        <text y={-30} textAnchor="middle" fontFamily={F.mono} fontSize={27} fill={C.nv2} opacity={Math.min(1, Math.sin(p * Math.PI) * 2.2)}>{label}</text>
      </g>
    );
  };
  return (
    <AbsoluteFill>
      <Caption text="One round trip. *Connected.*" start={a + 2} out={bar(S.keys)} dark />
      <OnHero k={CARD} o={o}>
        <svg width={1180} height={520} style={{ position: "absolute" }}>
          <line x1={L} x2={R} y1={Y} y2={Y} stroke={C.nv3} strokeWidth={2} strokeDasharray="4 12" opacity={0.4 * (1 - up)} />
          <line x1={L} x2={R} y1={Y} y2={Y} stroke={C.orange} strokeWidth={6} opacity={up} style={{ filter: `drop-shadow(0 0 12px #ff8a1f)` }} />
          {pkt(p1, 1, "initiation · 148 B")}
          {pkt(p2, -1, "response · 92 B")}
          <Laptop x={L} y={Y} s={0.85} />
          <Board x={R} y={Y} s={0.8} />
        </svg>
        <Mono style={{ position: "absolute", left: L - 120, width: 240, top: Y + 70, textAlign: "center", color: C.nv2, fontSize: 26 }}>your device</Mono>
        <Mono style={{ position: "absolute", left: R - 140, width: 280, top: Y + 70, textAlign: "center", color: C.nv2, fontSize: 26 }}>gateway</Mono>
        <div style={{ position: "absolute", left: 0, right: 0, top: 420, textAlign: "center", fontFamily: F.body, fontWeight: 600, fontSize: 28,
          color: C.sun2, opacity: up, transform: `translateY(${((1 - up) * 14).toFixed(3)}px)`, letterSpacing: "0.04em" }}>SESSION UP · KEYS ONLY THESE TWO SHARE</div>
      </OnHero>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   8. Fresh keys every two minutes (on the disc)
   ------------------------------------------------------------------------- */
const KeyGlyph: React.FC<{ s?: number; color?: string }> = ({ s = 1, color = C.orange }) => (
  <svg width={120 * s} height={60 * s} viewBox="0 0 120 60">
    <circle cx={30} cy={30} r={20} fill="none" stroke={color} strokeWidth={9} />
    <path d="M50 30 H112 M92 30 V48 M106 30 V44" stroke={color} strokeWidth={9} strokeLinecap="round" fill="none" />
  </svg>
);

// two time-lapsed rekeys: the ring fills, a new key drops in, and the ring runs down from 2:00
export const REKEY_T0 = bar(S.keys) + 16;
export const REKEY_SPAN = (bar(S.seal) - REKEY_T0) / 1.55;
const FILL = 16;

const Rekey: React.FC = () => {
  const f = useFrame();
  const a = bar(S.keys), b = bar(S.seal);
  const o = prog(f, a + 2, a + 20, ease.sym) * (1 - prog(f, b - 10, b + 4, ease.sym));
  const local = f - REKEY_T0;
  const c = Math.max(0, Math.min(1, Math.floor(local / REKEY_SPAN)));
  const lc = local - c * REKEY_SPAN;
  const fill = prog(lc, 0, FILL, ease.inOut);
  const run = Math.max(0, Math.min(1, (lc - FILL) / (REKEY_SPAN - FILL)));
  const arc = local < 0 ? 0 : c === 0 ? fill * (1 - run) : lerp(0, 1, fill) * (1 - run);
  // the counter reads whole frames, so motion-blur samples never mix two numbers
  const lcI = Math.round(f) - REKEY_T0 - c * REKEY_SPAN;
  const secs = local < 0 ? 120 : Math.max(0, Math.round(120 * (1 - Math.max(0, Math.min(1, (lcI - FILL) / (REKEY_SPAN - FILL))))));
  const R = 170, circ = 2 * Math.PI * R;
  const keyIn = (k: number) => prog(f, REKEY_T0 + k * REKEY_SPAN, REKEY_T0 + k * REKEY_SPAN + 18, ease.out);
  const keyOut = (k: number) => prog(f, REKEY_T0 + (k + 1) * REKEY_SPAN - 2, REKEY_T0 + (k + 1) * REKEY_SPAN + 12, ease.in);
  return (
    <AbsoluteFill>
      <Caption text="Fresh keys every *two minutes.*" start={a - 2} out={b} dark />
      <OnHero k={DISC} o={o}>
        <svg width={412} height={412} style={{ position: "absolute" }}>
          <circle cx={206} cy={206} r={R} fill="none" stroke={C.navy3} strokeWidth={22} />
          {arc > 0.0005 && <circle cx={206} cy={206} r={R} fill="none" stroke={C.orange} strokeWidth={22} strokeLinecap="round"
            strokeDasharray={`${(circ * arc).toFixed(2)} ${circ}`} transform="rotate(-90 206 206)" />}
        </svg>
        <div style={{ position: "absolute", left: 56, top: 126, width: 300, textAlign: "center" }}>
          <div style={{ position: "relative", height: 64 }}>
            {[0, 1].map((k) => (
              <div key={k} style={{ position: "absolute", inset: 0, display: "flex", justifyContent: "center",
                opacity: keyIn(k) * (1 - keyOut(k)), transform: `translateY(${((1 - keyIn(k)) * 22 - keyOut(k) * 22).toFixed(3)}px)` }}>
                <KeyGlyph s={0.9} color={k === 0 ? C.orange : C.sun2} />
              </div>
            ))}
          </div>
          <div style={{ fontFamily: F.display, fontWeight: 600, fontSize: 64, color: "#fff", fontVariantNumeric: "tabular-nums", letterSpacing: "-0.02em" }}>
            {Math.floor(secs / 60)}:{String(secs % 60).padStart(2, "0")}
          </div>
        </div>
      </OnHero>
      <Mono style={{ position: "absolute", left: 0, right: 0, top: 890, textAlign: "center", color: C.navy1, fontFamily: F.body, fontWeight: 500, fontSize: 32,
        opacity: prog(f, a + 20, a + 38, ease.sym) * (1 - prog(f, b - 12, b, ease.sym)), transform: `translateY(${((1 - prog(f, a + 20, a + 38)) * 16).toFixed(3)}px)` }}>
        forward secrecy · a key pair for every device
      </Mono>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   9. Sealed packets, a replay refused (the pillar is the gate)
   ------------------------------------------------------------------------- */
export const REPLAY_HIT = at(S.seal, 4) + 30;
const Seal: React.FC = () => {
  const f = useFrame();
  const a = bar(S.seal), b = bar(S.guard);
  const t = (f - a) / 60;
  const gateX = 960;
  const o = prog(f, a - 4, a + 14, ease.sym) * (1 - prog(f, b - 10, b + 4, ease.sym));
  const lane = (i: number) => ((((t * 330 + i * 260) % 1820) + 1820) % 1820) - 60;
  // the replay accelerates in, hits the gate, and is thrown back
  const hit = REPLAY_HIT;
  const inP = prog(f, hit - 30, hit, Easingish.inQuad);
  const back = prog(f, hit, hit + 34, ease.out);
  const rx = f < hit ? lerp(2060, gateX + 94, inP) : gateX + 94 + 300 * back;
  const ro = f < hit - 30 ? 0 : 1 - prog(f, hit + 40, hit + 60, ease.sym);
  const flash = f >= hit ? 1 - prog(f, hit, hit + 24, ease.out) : 0;
  const Pill = ({ sealed, seq }: { sealed: boolean; seq: number }) => sealed ? (
    <g>
      <rect x={-56} y={-30} width={112} height={60} rx={30} fill={C.orange} />
      <rect x={-34} y={-8} width={22} height={18} rx={4} fill={C.cream0} />
      <path d="M-29 -8 v-6 a6 6 0 0 1 12 0 v6" stroke={C.cream0} strokeWidth={4} fill="none" />
      <text x={4} y={8} fontFamily={F.mono} fontSize={23} fill={C.cream0}>#{seq}</text>
    </g>
  ) : (
    <g>
      <rect x={-62} y={-26} width={124} height={52} rx={14} fill={C.cream0} stroke="rgba(20,33,61,.15)" />
      <text x={0} y={7} textAnchor="middle" fontFamily={F.mono} fontSize={23} fill={C.ink2}>hello…</text>
    </g>
  );
  return (
    <AbsoluteFill>
      <Caption text="Every packet *sealed.* Replays *refused.*" start={a - 2} out={b} step={4} dark />
      <svg width="1920" height="1080" style={{ position: "absolute", opacity: o }}>
        <defs>
          <clipPath id="before"><rect x={0} y={0} width={gateX} height={1080} /></clipPath>
          <clipPath id="after"><rect x={gateX} y={0} width={1920 - gateX} height={1080} /></clipPath>
        </defs>
        <rect x={120} y={600} width={1680} height={8} rx={4} fill="rgba(20,33,61,.18)" />
        {/* each packet is plain until the gate and sealed after it: it changes as it passes through, never all at once */}
        <g clipPath="url(#before)">
          {Array.from({ length: 7 }, (_, i) => <g key={i} transform={`translate(${lane(i).toFixed(2)},604)`}><Pill sealed={false} seq={37 + i} /></g>)}
        </g>
        <g clipPath="url(#after)">
          {Array.from({ length: 7 }, (_, i) => <g key={i} transform={`translate(${lane(i).toFixed(2)},604)`}><Pill sealed seq={37 + i} /></g>)}
        </g>
        <text x={gateX} y={450} textAnchor="middle" fontFamily={F.mono} fontSize={28} fill={C.navy1}>ChaCha20-Poly1305</text>
        {/* the replayed copy of #41 */}
        {ro > 0 && (
          <g transform={`translate(${rx.toFixed(2)},700)`} opacity={ro}>
            <rect x={-76} y={-30} width={152} height={60} rx={30} fill={C.critical} />
            <text x={0} y={8} textAnchor="middle" fontFamily={F.mono} fontSize={23} fill="#fff">#41 again</text>
            <text x={0} y={70} textAnchor="middle" fontFamily={F.mono} fontSize={26} fill={C.navy1} opacity={prog(f, hit + 4, hit + 20, ease.sym)}>replay · dropped</text>
          </g>
        )}
        {flash > 0 && <circle cx={gateX + 18} cy={700} r={20 + 70 * (1 - flash)} fill="none" stroke={C.critical} strokeWidth={4} opacity={flash} />}
      </svg>
    </AbsoluteFill>
  );
};
const Easingish = { inQuad: (x: number) => x * x };

/* ----------------------------------------------------------------------------
   10. Guard rails: kill switch, DNS, ML
   ------------------------------------------------------------------------- */
const CreamCard: React.FC<{ x: number; y: number; w: number; h: number; inAt: number; out: number; dir: -1 | 1; children: React.ReactNode }> = ({ x, y, w, h, inAt, out, dir, children }) => {
  const f = useFrame();
  const i = prog(f, inAt, inAt + 22, ease.out);
  const l = prog(f, out - 12, out + 8, ease.in);
  return (
    <div style={{ position: "absolute", left: x, top: y, width: w, height: h, borderRadius: 40, background: C.cream0,
      boxShadow: "0 30px 60px -30px rgba(150,60,0,.55), 0 4px 14px -6px rgba(150,60,0,.2)", opacity: Math.min(1, i * 1.6) * (1 - l),
      transform: `translate(${(dir * l * 140).toFixed(3)}px, ${((1 - i) * 60).toFixed(3)}px) scale(${(0.94 + 0.06 * i).toFixed(5)})`, padding: 44 }}>
      {children}
    </div>
  );
};
const Icon: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div style={{ height: 84, display: "flex", alignItems: "center" }}>{children}</div>
);
const CardTitle: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div style={{ fontFamily: F.display, fontWeight: 600, fontSize: 42, color: C.ink1, letterSpacing: "-0.02em", marginTop: 26 }}>{children}</div>
);
const CardSub: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div style={{ fontFamily: F.body, fontWeight: 500, fontSize: 26, color: C.ink2, marginTop: 12, lineHeight: 1.38 }}>{children}</div>
);

export const CARD_AT = [at(S.guard, 1.75), at(S.guard, 0.75), at(S.guard, 2.75)]; // left, middle, right
const Guard: React.FC = () => {
  const f = useFrame();
  const a = bar(S.guard), b = bar(S.app);
  const [c1, c2, c3] = CARD_AT;
  const tog = prog(f, c1 + 16, c1 + 30, ease.inOut);
  const W = 500, H = 470, Y = 330;
  const spark = Array.from({ length: 28 }, (_, i) => 70 - 18 * Math.sin(i * 0.9) * (0.6 + rnd(`sp${i}`) * 0.5) - (i === 19 ? 46 : 0));
  const sparkDraw = prog(f, c3 + 8, c3 + 36, ease.inOut);
  const mid = prog(f, c2 - 4, c2 + 14, ease.sym) * (1 - prog(f, b - 10, b + 4, ease.sym));
  return (
    <AbsoluteFill>
      <Caption text="Locked down, *even when it breaks.*" start={a - 2} out={b} step={4} y={130} size={68} dark />
      <CreamCard x={160} y={Y} w={W} h={H} inAt={c1} out={b - 8} dir={-1}>
        <Icon>
          <div style={{ width: 120, height: 66, borderRadius: 999, background: C.cream2, position: "relative" }}>
            <div style={{ position: "absolute", inset: 0, borderRadius: 999, background: C.orange, opacity: tog }} />
            <div style={{ position: "absolute", top: 7, left: 7 + tog * 54, width: 52, height: 52, borderRadius: "50%", background: "#fff", boxShadow: "0 3px 8px rgba(120,60,0,.3)" }} />
          </div>
        </Icon>
        <CardTitle>Kill switch</CardTitle>
        <CardSub>If the tunnel drops, your traffic stops. Nothing leaks out in the clear.</CardSub>
      </CreamCard>
      {/* the middle card is the hero shape itself */}
      <OnHero k={MID} o={mid}>
        <div style={{ padding: 44, transform: `translateY(${((1 - prog(f, c2 - 4, c2 + 18)) * 24).toFixed(3)}px)` }}>
          <Icon><svg width={70} height={70} viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill={C.orange} /><path d="m8.5 12 2.4 2.4 4.6-4.8" stroke="#fff" strokeWidth={2.2} fill="none" strokeLinecap="round" strokeLinejoin="round" /></svg></Icon>
          <CardTitle>No DNS leaks</CardTitle>
          <CardSub>Name lookups go through the tunnel to the gateway, not to your ISP.</CardSub>
        </div>
      </OnHero>
      <CreamCard x={1260} y={Y} w={W} h={H} inAt={c3} out={b - 8} dir={1}>
        <Icon><svg width={412} height={84}>
          <polyline points={spark.map((v, i) => `${i * 15},${v}`).join(" ")} fill="none" stroke={C.navy2} strokeWidth={3.5} strokeLinejoin="round"
            strokeDasharray={600} strokeDashoffset={600 * (1 - sparkDraw)} />
          <circle cx={19 * 15} cy={spark[19]} r={13} fill="none" stroke={C.critical} strokeWidth={3.5} opacity={prog(f, c3 + 28, c3 + 40, ease.sym)} />
        </svg></Icon>
        <CardTitle>ML anomaly detection</CardTitle>
        <CardSub>The gateway measures every packet's shape for a model that spots attacks.</CardSub>
      </CreamCard>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   11. The app, on Windows and Android
   ------------------------------------------------------------------------- */
const AppHome: React.FC<{ w: number; h: number; on: number; secs: number; t: number; scale?: number; readout?: number }> = ({ w, h, on, secs, t, scale = 1, readout = 1 }) => {
  const r = 96 * scale;
  const cw = w - 32 * scale, ch = h - 210 * scale;
  const ocx = cw / 2, ocy = ch / 2 + 44 * scale;
  return (
    <div style={{ position: "absolute", inset: 0, background: `linear-gradient(160deg, ${C.sun1}, ${C.sun2} 40%, ${C.sun3} 75%, ${C.sun4})` }}>
      <div style={{ position: "absolute", left: 18 * scale, top: 16 * scale, display: "flex", alignItems: "center", gap: 10 * scale }}>
        <Mark size={34 * scale} />
        <span style={{ fontFamily: F.display, fontWeight: 700, fontSize: 21 * scale, color: C.ink1 }}>CapstoneVPN</span>
      </div>
      <div style={{ position: "absolute", left: 16 * scale, right: 16 * scale, top: 66 * scale, height: ch, borderRadius: 30 * scale,
        background: `linear-gradient(180deg, ${C.navy2}, ${C.navy0})`, overflow: "hidden" }}>
        <div style={{ position: "absolute", top: 22 * scale, left: 0, right: 0, textAlign: "center", fontFamily: F.ui, fontSize: 14 * scale, fontWeight: 600, color: C.nv2 }}>
          {on > 0.5 ? "Connected for" : "Not connected"}
        </div>
        <div style={{ position: "absolute", top: 42 * scale, left: 0, right: 0, textAlign: "center", fontFamily: F.display, fontWeight: 700, fontSize: 40 * scale, color: "#fff", fontVariantNumeric: "tabular-nums" }}>
          00:00:{String(secs).padStart(2, "0")}
        </div>
        <svg width={cw} height={ch} style={{ position: "absolute" }}>
          <OrbDefs />
          <circle cx={ocx} cy={ocy} r={r * 0.75} fill={C.navy3} opacity={1 - on} />
          {on > 0.002 && (
            <g transform={`translate(${ocx} ${ocy}) scale(${(0.4 + 0.6 * on).toFixed(5)}) translate(${-ocx} ${-ocy})`} opacity={Math.min(1, on * 2)}>
              <Orb cx={ocx} cy={ocy} r={r} t={t * 1.6} glow={on} />
            </g>
          )}
          <circle cx={ocx} cy={ocy} r={r * 0.44} fill="#fff" opacity={0.95 * readout} />
        </svg>
        <div style={{ position: "absolute", left: 0, right: 0, top: ch / 2 + 14 * scale, textAlign: "center", opacity: readout }}>
          <div style={{ fontFamily: F.display, fontWeight: 700, fontSize: 40 * scale, color: C.navy1, lineHeight: 1 }}>{on > 0.5 ? "19.6" : "—"}</div>
          <div style={{ fontFamily: F.ui, fontWeight: 700, fontSize: 13 * scale, color: C.ink2 }}>Mb/s</div>
        </div>
      </div>
      {/* the app's pill, below the card with clear space */}
      <div style={{ position: "absolute", left: "50%", transform: "translateX(-50%)", bottom: 68 * scale, height: 54 * scale, width: Math.min(w * 0.62, 300 * scale),
        display: "flex", alignItems: "center", justifyContent: "center", gap: 10 * scale, borderRadius: 999,
        background: `linear-gradient(180deg, #fffdf8, ${C.cream1})`, fontFamily: F.display, fontWeight: 700, fontSize: 21 * scale, color: C.orangeDeep,
        boxShadow: `0 ${10 * scale}px ${22 * scale}px -${10 * scale}px rgba(120,50,0,.65), inset 0 -${3 * scale}px 0 rgba(220,150,80,.25)`, whiteSpace: "nowrap" }}>
        <svg width={20 * scale} height={20 * scale} viewBox="0 0 24 24" fill="none" stroke={C.orangeDeep} strokeWidth={2.6} strokeLinecap="round">
          <path d="M12 3v8" /><path d="M6.4 6.6a8 8 0 1 0 11.2 0" />
        </svg>
        {on > 0.5 ? "Disconnect" : "Connect"}
      </div>
      <div style={{ position: "absolute", left: 0, right: 0, bottom: 24 * scale, textAlign: "center", fontFamily: F.appMono, fontSize: 13 * scale, color: C.burnt }}>
        {on > 0.5 ? "Split tunnel · ping 3 ms" : "Raspberry Pi gateway"}
      </div>
    </div>
  );
};

export const CLICK = at(S.app, 3);
const AppShot: React.FC = () => {
  const f = useFrame();
  const a = bar(S.app), b = bar(S.end);
  const click = CLICK;
  const on = prog(f, click, click + 28);
  const onPhone = prog(f, click + BEAT, click + BEAT + 28);
  const fi = Math.round(f); // timers read whole frames
  const secs = Math.max(0, Math.floor((fi - click) / 60));
  const t = f / 60;
  // cursor glides in, taps Connect on the beat, then slides off so it never sits on the label
  const cx = interpolate(f, [a + 8, click - 4, click + 12, click + 46], [1240, 655, 655, 1010], { ...clamp, easing: ease.inOut });
  const cy = interpolate(f, [a + 8, click - 4, click + 12, click + 46], [1110, 784, 784, 930], { ...clamp, easing: ease.inOut });
  const press = 1 - 0.18 * Math.max(0, 1 - Math.abs(f - click) / 6);
  const win = prog(f, a + 4, a + 16, ease.sym); // the window's content, pinned to the hero as it grows into the window
  const phone = prog(f, a + 6, a + 36, ease.out);
  const labels = prog(f, a + 18, a + 38, ease.sym);
  const readout = 1 - prog(f, b - 40, b - 26, ease.sym);
  const ring = prog(f, click, click + 26, ease.out);
  return (
    <AbsoluteFill style={{ transformOrigin: DIVE_ORIGIN, transform: `scale(${diveZ(f).toFixed(5)})` }}>
      <Caption text="One *tap.*" start={a + 2} out={b - 30} y={70} size={70} dark />
      <OnHero k={WIN} o={win}>
        <div style={{ position: "absolute", inset: 0, background: C.cream0 }}>
          <div style={{ height: 40, background: "#f6efe4", display: "flex", alignItems: "center", padding: "0 18px", gap: 10, fontFamily: F.ui, fontSize: 15, color: C.ink2 }}>
            <span style={{ fontWeight: 700 }}>CapstoneVPN</span><span style={{ marginLeft: "auto", letterSpacing: 18 }}>– ▢ ✕</span>
          </div>
          <div style={{ position: "absolute", top: 40, left: 0, right: 0, bottom: 0 }}>
            <AppHome w={860} h={660} on={on} secs={secs} t={t} scale={1.25} readout={readout} />
          </div>
        </div>
      </OnHero>
      <Mono style={{ position: "absolute", left: 230, width: 860, top: 930, textAlign: "center", color: C.navy1, fontSize: 28, opacity: labels }}>Windows</Mono>
      {/* Android phone: rises in beside the window */}
      <div style={{ position: "absolute", left: 1260, top: 180, width: 400, height: 760, borderRadius: 56, background: C.navy0, padding: 14,
        boxShadow: "0 50px 90px -40px rgba(70,25,0,.7)", opacity: Math.min(1, phone * 1.8), transform: `translateY(${((1 - phone) * 120).toFixed(3)}px)` }}>
        <div style={{ position: "relative", width: "100%", height: "100%", borderRadius: 44, overflow: "hidden" }}>
          <AppHome w={372} h={732} on={onPhone} secs={Math.max(0, Math.floor((fi - click - BEAT) / 60))} t={t + 0.7} scale={1.0} />
        </div>
      </div>
      <Mono style={{ position: "absolute", left: 1260, width: 400, top: 960, textAlign: "center", color: C.navy1, fontSize: 28, opacity: labels }}>Android</Mono>
      {/* cursor */}
      <svg width="40" height="40" viewBox="0 0 24 24" style={{ position: "absolute", left: cx, top: cy, transform: `scale(${press})`, transformOrigin: "0 0",
        filter: "drop-shadow(0 3px 4px rgba(0,0,0,.35))", opacity: prog(f, a + 8, a + 22, ease.sym) }}>
        <path d="M3 2l7.5 19 2.6-7.7L21 10.6z" fill={C.navy1} stroke="#fff" strokeWidth={1.4} strokeLinejoin="round" />
      </svg>
      {f >= click && f < click + 26 && (
        <div style={{ position: "absolute", left: 660 - 60 * ring, top: 791 - 60 * ring, width: 120 * ring, height: 120 * ring,
          borderRadius: "50%", border: `3px solid ${C.orange}`, opacity: 1 - prog(f, click, click + 26, ease.sym) }} />
      )}
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   12. End card: the orb pulls back out into the sun on the horizon
   ------------------------------------------------------------------------- */
const WinGlyph: React.FC<{ s: number; color: string }> = ({ s, color }) => (
  <svg width={s} height={s} viewBox="0 0 24 24">
    {[[2, 2], [13, 2], [2, 13], [13, 13]].map(([x, y]) => <rect key={`${x}${y}`} x={x} y={y} width={9} height={9} rx={1.6} fill={color} />)}
  </svg>
);
const DroidGlyph: React.FC<{ s: number; color: string; eye: string }> = ({ s, color, eye }) => (
  <svg width={s} height={s} viewBox="0 0 24 24">
    <path d="M7.6 8.6 5.8 5.6 M16.4 8.6 18.2 5.6" stroke={color} strokeWidth={1.8} strokeLinecap="round" />
    <path d="M3 18.5a9 9 0 0 1 18 0Z" fill={color} />
    <circle cx={8.4} cy={14} r={1.3} fill={eye} />
    <circle cx={15.6} cy={14} r={1.3} fill={eye} />
  </svg>
);
const Pill: React.FC<{ at: number; children: React.ReactNode }> = ({ at: a0, children }) => {
  const f = useFrame();
  const p = prog(f, a0, a0 + 22, ease.out);
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 14, height: 72, padding: "0 30px 0 24px", borderRadius: 999,
      background: `linear-gradient(180deg, ${C.navy2}, ${C.navy1})`, boxShadow: "0 18px 30px -18px rgba(20,33,61,.7)",
      fontFamily: F.display, fontWeight: 600, fontSize: 32, color: C.cream0, letterSpacing: "-0.01em",
      opacity: Math.min(1, p * 1.6), transform: `translateY(${((1 - p) * 36).toFixed(3)}px) scale(${(0.92 + 0.08 * p).toFixed(5)})` }}>{children}</div>
  );
};

const EndCard: React.FC = () => {
  const f = useFrame();
  const a = bar(S.end);
  const t = f / 60;
  // the orb the dive went into pulls back out and settles as the sun on the horizon (log-even zoom, no jump)
  const q = prog(f, a, a + 54, ease.inOut);
  const r = f < a ? 120 * diveZ(f) : Math.exp(lerp(Math.log(120 * 40), Math.log(420), q));
  const ocx = f < a ? 660 : lerp(660, 960, q), ocy = f < a ? 586.25 : lerp(586.25, 1180, q);
  const push = 1 + 0.03 * prog(f, a + 20, a + 330, (x: number) => x); // a slow push-in, so the card never stands still
  // lockup, as at the title: the tile rises, slides left, and the name slides out from behind it
  const rise = prog(f, a + 18, a + 40, ease.out);
  const slide = prog(f, a + 38, a + 66, ease.inOut);
  const reveal = prog(f, a + 40, a + 70, ease.inOut);
  const T = 130, GAP = 28, NW = NAME_W * 0.8; // tile svg, gap, name width at 120 px
  const left = 960 - (T + GAP + NW) / 2, CY = 330;
  const tileX = left + (960 - T / 2 - left) * (1 - slide);
  const nameX = left + T + GAP - (NW + 110) * (1 - reveal);
  const avail = prog(f, at(S.end, 2.5), at(S.end, 2.5) + 20, ease.out);
  const credit = prog(f, at(S.end, 4.5), at(S.end, 4.5) + 26, ease.out);
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <OrbDefs />
        {/* soft rings rising off the sun on the beats, like the spark at the start of the film */}
        {[1, 2, 3, 4].map((k) => {
          const t0 = at(S.end, k + 0.5), p = prog(f, t0, t0 + 100, ease.out);
          return f >= t0 && p < 1 ? <circle key={k} cx={960} cy={1180} r={430 + p * 520} fill="none" stroke="#fff3d6" strokeWidth={3} strokeOpacity={(1 - prog(f, t0, t0 + 100, ease.sym)) * 0.4} /> : null;
        })}
        {/* fades in over the app's orb at the same size and place, so the hand-over can't be seen */}
        <g opacity={prog(f, a - 14, a, ease.sym)}>
          <Orb cx={ocx} cy={ocy} r={r} t={t * 1.6} glow={lerp(1, 0.75, q)} />
        </g>
      </svg>
      <AbsoluteFill style={{ transform: `scale(${push.toFixed(5)})`, transformOrigin: "50% 40%" }}>
        {/* the name, clipped at the tile's middle so it comes out from under it */}
        <div style={{ position: "absolute", left: tileX + T / 2, top: CY - 90, width: 1920, height: 180, overflow: "hidden" }}>
          <div style={{ position: "absolute", left: nameX - (tileX + T / 2), top: 0, height: 180, display: "flex", alignItems: "center",
            fontFamily: F.display, fontWeight: 700, fontSize: 120, letterSpacing: "-0.04em", color: C.navy1, whiteSpace: "nowrap" }}>CapstoneVPN</div>
        </div>
        <div style={{ position: "absolute", left: tileX, top: CY - T / 2, width: T, height: T, transform: `scale(${rise.toFixed(5)})`, opacity: Math.min(1, rise * 3) }}>
          <Mark size={T} draw={prog(f, a + 22, a + 50, ease.inOut)} glow={16} />
        </div>
        <div style={{ position: "absolute", left: 0, right: 0, top: 470, display: "flex", justifyContent: "center", alignItems: "center", gap: 22 }}>
          <div style={{ fontFamily: F.body, fontWeight: 500, fontSize: 36, color: C.navy1, marginRight: 6, opacity: avail, transform: `translateY(${((1 - avail) * 20).toFixed(3)}px)` }}>Available now on</div>
          <Pill at={at(S.end, 3)}><WinGlyph s={30} color={C.sun2} />Windows</Pill>
          <Pill at={at(S.end, 3.5)}><DroidGlyph s={36} color={C.sun2} eye={C.navy1} />Android</Pill>
        </div>
        <div style={{ position: "absolute", left: 0, right: 0, top: 618, textAlign: "center", fontFamily: F.body, fontWeight: 500, fontSize: 28, color: C.navy2,
          letterSpacing: "0.01em", opacity: credit, transform: `translateY(${((1 - credit) * 16).toFixed(3)}px)` }}>
          B.Tech capstone · Alok Kulkarni &amp; Manya Kapur
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   The cut
   ------------------------------------------------------------------------- */
export const Shots: React.FC = () => (
  <>
    <Hero />
    <Shot a={0} b={bar(S.riser)}>
      <Route />
      <Caption text="Every day, your traffic crosses networks *you don't control.*" start={14} out={bar(S.read)} step={5} y={170} />
      <Caption text="Anyone in between can *read it.*" start={bar(S.read) - 2} out={bar(S.built)} step={5} y={170} />
      <Caption text="So we built our own *VPN.*" start={bar(S.built) + 2} out={bar(S.scratch)} step={5} y={360} size={92} />
    </Shot>
    <Ripples />
    <Shot a={bar(S.scratch)} b={bar(S.riser)}>
      <AbsoluteFill style={{ justifyContent: "center" }}>
        <Line words={words("From *scratch.*", bar(S.scratch) + 8, 12)} out={bar(S.riser)} size={110} color={C.cream0} accent={C.sun2} />
      </AbsoluteFill>
    </Shot>
    <Shot a={bar(S.riser)} b={bar(S.drop) + 20}>
      <Tunnel />
      <Caption text="Our own protocol, *from first principles.*" start={bar(S.riser) + 10} out={at(S.riser, 6.5)} step={4} y={200} />
    </Shot>
    <Shot a={bar(S.drop) - 2} b={bar(S.shake) + 8}><Reveal /></Shot>
    <Shot a={bar(S.shake) - 4} b={bar(S.keys) + 6}><Handshake /></Shot>
    <Shot a={bar(S.keys) - 4} b={bar(S.seal) + 6}><Rekey /></Shot>
    <Shot a={bar(S.seal) - 6} b={bar(S.guard) + 6}><Seal /></Shot>
    <Shot a={bar(S.guard) - 4} b={bar(S.app) + 10}><Guard /></Shot>
    <Shot a={bar(S.app) - 4} b={bar(S.end) + 2}><AppShot /></Shot>
    <Shot a={bar(S.end) - 14} b={999999}><EndCard /></Shot>
  </>
);
