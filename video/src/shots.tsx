// Every shot of the film, in play order. Frames are absolute (film clock).
import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame } from "remotion";
import { C, F, Line, words, prog, ease, envelope, Mark, rnd } from "./lib";
import { Orb, OrbDefs } from "./world";
import { bar, at, BEAT, S } from "./timing";

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;

/** A shot visible in [a, b): it punches in (scale + blur, landing exactly) and snaps out. */
const Shot: React.FC<{ a: number; b: number; children: React.ReactNode; push?: number; cutIn?: boolean; cutOut?: boolean }> = ({ a, b, children, push = 0.05, cutIn, cutOut }) => {
  const f = useCurrentFrame();
  if (f < a - 1 || f >= b) return null;
  // cutIn / cutOut: the shot handles its own morph, so the wrapper stays still
  const i = cutIn ? 1 : prog(f, a, a + 14);
  const o = cutOut ? 0 : prog(f, b - 12, b, ease.in);
  const s = 1 + push * (1 - i) - 0.03 * o;
  return (
    <AbsoluteFill style={{ opacity: Math.min(1, i * 1.6) * (1 - o), transform: `scale(${s})` }}>
      {children}
    </AbsoluteFill>
  );
};

const Caption: React.FC<{ text: string; start: number; out: number; step?: number; y?: number; size?: number; dark?: boolean }> = ({ text, start, out, step = 5, y = 150, size = 84, dark = false }) => (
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
const toD = (pts: Pt[]) => pts.map((q, i) => `${i ? "L" : "M"}${q[0].toFixed(1)},${q[1].toFixed(1)}`).join("");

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

const Server: React.FC<{ x: number; y: number; color?: string }> = ({ x, y, color = C.cream0 }) => (
  <g transform={`translate(${x},${y})`} fill="none" stroke={color} strokeWidth={4} strokeLinejoin="round">
    {[-38, -6, 26].map((yy) => <rect key={yy} x={-54} y={yy} width={108} height={26} rx={7} />)}
    {[-25, 7, 39].map((yy) => <circle key={yy} cx={34} cy={yy} r={3} fill={color} stroke="none" />)}
  </g>
);

const Route: React.FC = () => {
  const f = useCurrentFrame();
  const t = f / 60;
  const draw = prog(f, 4, 50, ease.inOut);
  const reading = f >= bar(S.read);
  // bar 4: the hops drop away and the route pulls straight; bar 5: it shrinks to a point
  const clear = prog(f, bar(S.built), at(S.built, 2), ease.inOut);
  const flat = prog(f, at(S.built, 0.5), at(S.built, 2.5), ease.inOut);
  const shrink = prog(f, at(S.built, 2), at(S.scratch, 1.5), ease.inOut);
  const pts: Pt[] = ROUTE.pts
    .slice(0, Math.max(2, Math.ceil(ROUTE.pts.length * draw)))
    .map(([x, y]) => [960 + (x - 960) * (1 - shrink * 0.994), y + (660 - y) * flat]);
  const ends = 1 - clear;
  return (
    <svg width="1920" height="1080" style={{ position: "absolute" }}>
      {/* the route */}
      <path d={toD(pts)} fill="none" stroke={C.nv2} strokeOpacity={0.55 - shrink * 0.2} strokeWidth={3} strokeDasharray={shrink > 0.5 ? "0" : "3 12"} strokeLinecap="round" />
      {/* the point the route becomes */}
      {f >= at(S.scratch, 0.5) && [0, 1, 2, 3, 4, 5].map((k) => {
        const t0 = at(S.scratch, 0.5 + k * 0.5), p = prog(f, t0, t0 + 70, ease.out);
        return f >= t0 && p < 1 ? <circle key={k} cx={960} cy={660} r={10 + p * 170} fill="none" stroke={C.sun2} strokeOpacity={(1 - p) * 0.45} strokeWidth={2} /> : null;
      })}
      {shrink > 0.6 && <circle cx={960} cy={660} r={7 + 3 * Math.sin(t * 5)} fill={C.sun1} opacity={prog(f, at(S.built, 3.6), at(S.scratch, 1.5))} style={{ filter: "drop-shadow(0 0 14px #ffb43a)" }} />}
      {/* ends */}
      <g opacity={prog(f, 8, 26) * ends} transform={`translate(0 ${clear * 30})`}>
        <Laptop x={240} y={600} s={0.62} />
        <text x={240} y={712} textAnchor="middle" fontFamily={F.body} fontSize={26} fill={C.nv2}>you</text>
        <Server x={1690} y={598} />
        <text x={1690} y={712} textAnchor="middle" fontFamily={F.body} fontSize={26} fill={C.nv2}>a website</text>
      </g>
      {/* hops: they start watching once the caption says so */}
      {HOPS.map((h, i) => {
        const pop = prog(f, 16 + i * 8, 34 + i * 8);
        const gone = prog(f, bar(S.built) + i * 4, bar(S.built) + 14 + i * 4, ease.in);
        const watch = prog(f, bar(S.read) + i * 6, bar(S.read) + 16 + i * 6);
        // the packet that most recently crossed this hop (after reading began)
        let last = -1, lastAt = -1;
        PACKETS.forEach((_, k) => {
          const u = packetU(k, t);
          const crossed = u >= HOP_U[i] && u < HOP_U[i] + 0.5;
          const when = t - ((u - HOP_U[i]) * PERIOD);
          if (reading && crossed && when * 60 >= bar(S.read) && when > lastAt) { last = k; lastAt = when; }
        });
        const chipIn = last >= 0 ? prog(f, lastAt * 60, lastAt * 60 + 12) : 0;
        const s = pop * (1 - gone);
        return (
          <g key={h.name} transform={`translate(${h.x} ${h.y}) scale(${0.6 + 0.4 * s})`} opacity={s}>
            <circle r={22 + watch * 6 * (0.5 + 0.5 * Math.sin(t * 6 + i))} fill="none" stroke={C.orange} strokeOpacity={watch * 0.35} strokeWidth={2} />
            <circle r={16} fill={C.navy0} stroke={watch > 0.5 ? C.orange : C.nv2} strokeWidth={3} />
            <circle r={5} fill={watch > 0.5 ? C.sun2 : C.nv2} />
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
        if (u < 0 || draw < 1 || f > bar(S.built) + 10) return null;
        const [x, y] = pointAt(ROUTE, u);
        const w = label.length * 17.2 + 40;
        const o = Math.min(1, u * 14, (1 - u) * 14) * (1 - prog(f, bar(S.built) - 4, bar(S.built) + 8));
        return (
          <g key={label} transform={`translate(${x.toFixed(1)} ${y.toFixed(1)})`} opacity={o}>
            <rect x={-w / 2} y={-23} width={w} height={46} rx={23} fill="rgba(14,24,48,.92)" stroke="rgba(255,255,255,.28)" strokeWidth={1.5} />
            <text y={9} textAnchor="middle" fontFamily={F.mono} fontSize={27} fill={C.cream0}>{label}</text>
          </g>
        );
      })}
    </svg>
  );
};

/* ----------------------------------------------------------------------------
   5. The tunnel: the point stretches into a lit tube (riser)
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
/** The part of a sampled path between fractions u0 and u1 of its length. */
const subPath = (p: Path, u0: number, u1: number): Pt[] => {
  if (u1 - u0 < 0.002) return [pointAt(p, u0), pointAt(p, u0 + 0.002)];
  const d0 = u0 * p.total, d1 = u1 * p.total;
  return [pointAt(p, u0), ...p.pts.filter((_, i) => p.len[i] > d0 && p.len[i] < d1), pointAt(p, u1)];
};

const Tunnel: React.FC = () => {
  const f = useCurrentFrame();
  const t = f / 60;
  const a = bar(S.riser);
  // the point from "From scratch." splits in two; each half draws the tube behind it on its way out
  const open = prog(f, a, a + 40, ease.inOut);
  const lift = prog(f, a, a + 40, ease.inOut);
  const ends = prog(f, a + 34, a + 50, ease.out);
  const glow = prog(f, at(S.riser, 2), bar(S.drop));
  const chips = ["X25519", "ChaCha20-Poly1305", "HKDF-SHA256"];
  // the last two beats: the tube pulls into one bright point, which the drop opens into the sun
  const col = prog(f, at(S.riser, 6), bar(S.drop), ease.in);
  const fade = 1 - prog(f, at(S.riser, 6), at(S.riser, 7.2));
  const core = prog(f, at(S.riser, 6.5), bar(S.drop), ease.in);
  // drawn span of the tube: opens from the centre, and at the end draws back into it (no squashing)
  const half = 0.5 * open * (1 - col);
  const u0 = 0.5 - half, u1 = 0.5 + half;
  const D = toD(subPath(TUBE, u0, u1));
  const [hx0, hy0] = pointAt(TUBE, u0), [hx1, hy1] = pointAt(TUBE, u1);
  const cy = 660 + (620 - 660) * lift - 80 * col;
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <defs>
          <radialGradient id="core">
            <stop offset="0" stopColor="#fff6dc" />
            <stop offset="0.35" stopColor="#ffd451" stopOpacity="0.9" />
            <stop offset="1" stopColor="#ff9330" stopOpacity="0" />
          </radialGradient>
        </defs>
        <g transform={`translate(0 ${(cy - 620).toFixed(2)})`}>
          {/* outer bloom */}
          <path d={D} fill="none" stroke={C.orange} strokeOpacity={0.1 + glow * 0.12} strokeWidth={110} strokeLinecap="round" style={{ filter: "blur(22px)" }} />
          {/* the tube: two fine gold walls around a dark core */}
          <path d={D} fill="none" stroke="rgba(255,212,81,.7)" strokeWidth={50} strokeLinecap="round" />
          <path d={D} fill="none" stroke="#0f1a33" strokeWidth={46} strokeLinecap="round" />
          <path d={D} fill="none" stroke={C.orange} strokeOpacity={0.12 + glow * 0.1} strokeWidth={46} strokeLinecap="round" />
          {/* light running through it */}
          <path d={D} fill="none" stroke="#ffd98a" strokeOpacity={0.55} strokeWidth={14} strokeLinecap="round"
            strokeDasharray="90 300" strokeDashoffset={-t * 520} style={{ filter: "blur(4px)" }} />
          {/* sealed packets travelling inside */}
          {[0, 1, 2, 3].map((k) => {
            const u = (t * 0.32 + k / 4) % 1;
            if (u < u0 + 0.03 || u > u1 - 0.03) return null; // only inside the drawn part
            const [x, y] = pointAt(TUBE, u);
            const o = Math.min(1, u * 10, (1 - u) * 10);
            return (
              <g key={k} transform={`translate(${x.toFixed(1)} ${y.toFixed(1)})`} opacity={o * ends}>
                <rect x={-22} y={-13} width={44} height={26} rx={13} fill={C.orange} />
                <rect x={-8} y={-5} width={13} height={11} rx={2.5} fill={C.cream0} />
                <path d="M-5 -5 v-3 a3.5 3.5 0 0 1 7 0 v3" stroke={C.cream0} strokeWidth={2.4} fill="none" />
              </g>
            );
          })}
          {/* the two bright heads drawing the tube (outward at the start, inward at the end) */}
          {[[hx0, hy0], [hx1, hy1]].map(([x, y], k) => {
            const o = Math.max(1 - prog(f, a + 36, a + 50), prog(f, at(S.riser, 6), at(S.riser, 6.4))) * (col > 0.97 ? 0 : 1);
            return o > 0 ? <circle key={k} cx={x} cy={y} r={10} fill="#fff3cf" opacity={o} style={{ filter: "drop-shadow(0 0 16px #ffb43a)" }} /> : null;
          })}
        </g>
        {/* each end blooms into its device as the head arrives */}
        <g opacity={ends * fade} transform={`translate(360 640) scale(${0.82 + 0.18 * ends}) translate(-360 -640)`}><Laptop x={360} y={640} /></g>
        <g opacity={ends * fade} transform={`translate(1560 640) scale(${0.82 + 0.18 * ends}) translate(-1560 -640)`}><Board x={1560} y={640} /></g>
        <circle cx={960} cy={540} r={20 + core * 150} fill="url(#core)" opacity={core} />
      </svg>
      <Mono style={{ position: "absolute", left: 220, width: 280, top: 720, textAlign: "center", color: C.nv2, fontSize: 26, opacity: ends * fade }}>your device</Mono>
      <Mono style={{ position: "absolute", left: 1400, width: 320, top: 720, textAlign: "center", color: C.nv2, fontSize: 26, opacity: ends * fade }}>Raspberry Pi gateway</Mono>
      <div style={{ position: "absolute", top: 830, left: 0, right: 0, display: "flex", justifyContent: "center", gap: 22, opacity: fade }}>
        {chips.map((c, i) => {
          const e = envelope(f, at(S.riser, 4 + i * 1.33), bar(S.drop) - 2, 10);
          return (
            <div key={c} style={{ opacity: e.v, transform: `translateY(${Math.round(e.rise)}px)`,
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
const Reveal: React.FC = () => {
  const f = useCurrentFrame();
  const d = bar(S.drop);
  // the point the tunnel collapsed into opens out into the sun
  const grow = prog(f, d - 2, d + 48);
  const t = f / 60;
  const rise = prog(f, d + 2, d + 22, ease.out); // tile grows out of the sun's core, centred
  const slide = prog(f, d + 22, d + 50, ease.inOut); // then moves to its place beside the name
  const reveal = prog(f, d + 22, d + 54, ease.inOut); // the name slides out from behind the tile
  const out = 1 - prog(f, bar(S.shake) - 10, bar(S.shake));
  const tag = envelope(f, at(S.drop, 2), bar(S.shake), 14);
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <OrbDefs />
        <Orb cx={960} cy={540} r={Math.max(4, 300 * grow)} t={t * 1.4} glow={0.9} />
      </svg>
      <div style={{ position: "absolute", inset: 0, display: "flex", alignItems: "center", justifyContent: "center", gap: 34 }}>
        <div style={{ position: "relative", zIndex: 2, transform: `translateX(${(465 * (1 - slide)).toFixed(2)}px) scale(${rise})`, opacity: Math.min(1, rise * 3) }}>
          <Mark size={150} draw={prog(f, d + 6, d + 34)} glow={18} />
        </div>
        {/* the name travels with the tile and slides out from behind it; the clip keeps it right of the tile */}
        <div style={{ fontFamily: F.display, fontWeight: 700, fontSize: 150, letterSpacing: "-0.04em", color: C.navy1, opacity: out,
          transform: `translateX(${(465 * (1 - slide) - 930 * (1 - reveal)).toFixed(2)}px)`,
          clipPath: `inset(-20% 0 -20% ${(930 * (1 - reveal)).toFixed(2)}px)` }}>CapstoneVPN</div>
      </div>
      <div style={{ position: "absolute", top: 690, left: 0, right: 0, textAlign: "center", fontFamily: F.body, fontWeight: 500, fontSize: 38,
        color: C.navy2, opacity: tag.v, filter: `blur(${tag.blur}px)`, transform: `translateY(${Math.round(tag.rise)}px)` }}>
        A Layer-3 VPN with its own protocol
      </div>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   7. The handshake on a navy card
   ------------------------------------------------------------------------- */
const NavyCard: React.FC<{ w: number; h: number; y: number; children: React.ReactNode }> = ({ w, h, y, children }) => (
  <div style={{ position: "absolute", left: (1920 - w) / 2, top: y, width: w, height: h, borderRadius: 52,
    overflow: "hidden" }}>
    {children}
  </div>
);

const Handshake: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.shake);
  const p1 = prog(f, at(S.shake, 2), at(S.shake, 3.4), ease.inOut);
  const p2 = prog(f, at(S.shake, 4), at(S.shake, 5.4), ease.inOut);
  const up = prog(f, at(S.shake, 6), at(S.shake, 6.6));
  const W = 1180, H = 520, L = 230, R = W - 230, Y = 290;
  const pkt = (p: number, dir: 1 | -1, label: string, show: boolean) => {
    if (!show) return null;
    const x = dir === 1 ? L + (R - L) * p : R - (R - L) * p;
    const y = Y - Math.sin(p * Math.PI) * 70;
    return (
      <g transform={`translate(${x},${y})`} opacity={p > 0 && p < 1 ? 1 : 0}>
        <rect x={-14} y={-14} width={28} height={28} rx={8} fill={dir === 1 ? C.sun2 : "#9fd6e8"} />
        <text y={-30} textAnchor="middle" fontFamily={F.mono} fontSize={27} fill={C.nv2} opacity={Math.min(1, Math.sin(p * Math.PI) * 2.2)}>{label}</text>
      </g>
    );
  };
  return (
    <AbsoluteFill>
      <Caption text="One round trip. *Connected.*" start={a + 4} out={bar(S.keys)} dark />
      <NavyCard w={W} h={H} y={360}>
        <svg width={W} height={H} style={{ position: "absolute" }}>
          <line x1={L} x2={R} y1={Y} y2={Y} stroke={up > 0 ? C.orange : C.nv3} strokeWidth={up > 0 ? 6 : 2} strokeDasharray={up > 0 ? "0" : "4 12"} opacity={0.4 + up * 0.6} style={{ filter: up ? `drop-shadow(0 0 ${12 * up}px #ff8a1f)` : undefined }} />
          {pkt(p1, 1, "initiation · 148 B", f >= at(S.shake, 2))}
          {pkt(p2, -1, "response · 92 B", f >= at(S.shake, 4))}
          <Laptop x={L} y={Y} s={0.85} />
          <Board x={R} y={Y} s={0.8} />
        </svg>
        <Mono style={{ position: "absolute", left: L - 120, width: 240, top: Y + 70, textAlign: "center", color: C.nv2, fontSize: 26 }}>your device</Mono>
        <Mono style={{ position: "absolute", left: R - 140, width: 280, top: Y + 70, textAlign: "center", color: C.nv2, fontSize: 26 }}>gateway</Mono>
        <div style={{ position: "absolute", left: 0, right: 0, top: 420, textAlign: "center", fontFamily: F.body, fontWeight: 600, fontSize: 28,
          color: C.sun2, opacity: up, letterSpacing: "0.04em" }}>SESSION UP · KEYS ONLY THESE TWO SHARE</div>
      </NavyCard>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   8. Fresh keys every two minutes
   ------------------------------------------------------------------------- */
const KeyGlyph: React.FC<{ s?: number; color?: string }> = ({ s = 1, color = C.orange }) => (
  <svg width={120 * s} height={60 * s} viewBox="0 0 120 60">
    <circle cx={30} cy={30} r={20} fill="none" stroke={color} strokeWidth={9} />
    <path d="M50 30 H112 M92 30 V48 M106 30 V44" stroke={color} strokeWidth={9} strokeLinecap="round" fill="none" />
  </svg>
);

const Rekey: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.keys), b = bar(S.seal);
  const span = (b - a - 20) / 2; // two time-lapsed rekeys
  const local = Math.max(0, f - a - 10);
  const cycle = Math.min(1.999, local / span);
  const k = Math.floor(cycle), p = cycle - k;
  const secs = Math.max(0, Math.round(120 * (1 - p)));
  const R = 170, circ = 2 * Math.PI * R;
  const swap = prog(f, a + 10 + span * (k) - 1, a + 10 + span * k + 16);
  return (
    <AbsoluteFill>
      <Caption text="Fresh keys every *two minutes.*" start={a + 4} out={b} dark />
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <circle cx={960} cy={640} r={R} fill="none" stroke={C.navy3} strokeWidth={22} />
        <circle cx={960} cy={640} r={R} fill="none" stroke={C.orange} strokeWidth={22} strokeLinecap="round"
          strokeDasharray={circ} strokeDashoffset={circ * p} transform="rotate(-90 960 640)" />
      </svg>
      <div style={{ position: "absolute", left: 960 - 150, top: 560, width: 300, textAlign: "center" }}>
        <div style={{ height: 64, display: "flex", justifyContent: "center", opacity: swap, transform: `translateY(${Math.round((1 - swap) * -18)}px)` }}>
          <KeyGlyph s={0.9} color={k === 0 ? C.orange : C.orangeDeep} />
        </div>
        <div style={{ fontFamily: F.display, fontWeight: 600, fontSize: 64, color: "#fff", fontVariantNumeric: "tabular-nums", letterSpacing: "-0.02em" }}>
          {Math.floor(secs / 60)}:{String(secs % 60).padStart(2, "0")}
        </div>
      </div>
      <Mono style={{ position: "absolute", left: 0, right: 0, top: 890, textAlign: "center", color: C.navy1, fontFamily: F.body, fontWeight: 500, fontSize: 32, opacity: prog(f, a + 20, a + 34) }}>
        forward secrecy · a key pair for every device
      </Mono>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   9. Sealed packets, a replay refused
   ------------------------------------------------------------------------- */
const Seal: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.seal), b = bar(S.guard);
  const t = (f - a) / 60;
  const gateX = 960;
  const items = Array.from({ length: 7 }, (_, i) => i);
  const dupAt = at(S.seal, 4);
  const dp = prog(f, dupAt, dupAt + 34, ease.out);
  const bounce = prog(f, dupAt + 34, dupAt + 58, ease.out);
  return (
    <AbsoluteFill>
      <Caption text="Every packet *sealed.* Replays *refused.*" start={a + 4} out={b} step={4} dark />
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <rect x={120} y={600} width={1680} height={8} rx={4} fill="rgba(20,33,61,.18)" />
        {items.map((i) => {
          const x = ((t * 330 + i * 260) % 1820) - 60;
          const sealed = x > gateX;
          const seq = 37 + i;
          return (
            <g key={i} transform={`translate(${x},604)`}>
              {sealed ? (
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
              )}
            </g>
          );
        })}
        {/* the gate */}
        <text x={gateX} y={460} textAnchor="middle" fontFamily={F.mono} fontSize={28} fill={C.navy1}>ChaCha20-Poly1305</text>
        {/* a replayed copy of #41 arrives from the right and bounces off */}
        {f >= dupAt && (
          <g transform={`translate(${1700 - dp * (1700 - gateX - 80) + bounce * 260},${700})`} opacity={1 - prog(f, dupAt + 70, dupAt + 84)}>
            <rect x={-76} y={-30} width={152} height={60} rx={30} fill={C.critical} />
            <text x={0} y={8} textAnchor="middle" fontFamily={F.mono} fontSize={23} fill="#fff">#41 again</text>
            <text x={0} y={70} textAnchor="middle" fontFamily={F.mono} fontSize={26} fill={C.navy1} opacity={bounce}>replay · dropped</text>
          </g>
        )}
      </svg>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   10. Guard rails: kill switch, DNS, ML
   ------------------------------------------------------------------------- */
const CreamCard: React.FC<{ x: number; y: number; w: number; h: number; inAt: number; out: number; children: React.ReactNode; bare?: boolean }> = ({ x, y, w, h, inAt, out, children, bare }) => {
  const f = useCurrentFrame();
  const e = envelope(f, inAt, out, 12, 8);
  const s = 0.9 + 0.1 * prog(f, inAt, inAt + 12);
  if (bare) // the hero shape is this card's body; only its content fades in
    return <div style={{ position: "absolute", left: x, top: y, width: w, height: h, padding: 44, opacity: prog(f, inAt, inAt + 12) * (1 - prog(f, out - 8, out)) }}>{children}</div>;
  return (
    <div style={{ position: "absolute", left: x, top: y, width: w, height: h, borderRadius: 40, background: C.cream0,
      boxShadow: "0 30px 60px -30px rgba(150,60,0,.55), 0 4px 14px -6px rgba(150,60,0,.2)", opacity: e.v,
      transform: `translateY(${Math.round(e.rise * 2)}px) scale(${s})`, filter: `blur(${e.blur * 0.6}px)`, padding: 44 }}>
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

const Guard: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.guard), b = bar(S.app);
  const c2 = at(S.guard, 0.75), c1 = at(S.guard, 1.75), c3 = at(S.guard, 2.75);
  const tog = prog(f, c1 + 14, c1 + 24);
  const W = 500, H = 470, Y = 330;
  const spark = Array.from({ length: 28 }, (_, i) => 70 - 18 * Math.sin(i * 0.9) * (0.6 + rnd(`sp${i}`) * 0.5) - (i === 19 ? 46 : 0));
  const sparkDraw = prog(f, c3 + 6, c3 + 30, ease.inOut);
  return (
    <AbsoluteFill>
      <Caption text="Locked down, *even when it breaks.*" start={a + 2} out={b} step={4} y={130} size={68} dark />
      <CreamCard x={160} y={Y} w={W} h={H} inAt={c1} out={b}>
<Icon>
        <div style={{ width: 120, height: 66, borderRadius: 999, background: tog > 0.5 ? C.orange : C.cream2, position: "relative" }}>
          <div style={{ position: "absolute", top: 7, left: 7 + tog * 54, width: 52, height: 52, borderRadius: "50%", background: "#fff", boxShadow: "0 3px 8px rgba(120,60,0,.3)" }} />
        </div></Icon>
        <CardTitle>Kill switch</CardTitle>
        <CardSub>If the tunnel drops, your traffic stops. Nothing leaks out in the clear.</CardSub>
      </CreamCard>
      <CreamCard x={710} y={Y} w={W} h={H} inAt={c2} out={b} bare>
<Icon><svg width={70} height={70} viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill={C.orange} /><path d="m8.5 12 2.4 2.4 4.6-4.8" stroke="#fff" strokeWidth={2.2} fill="none" strokeLinecap="round" strokeLinejoin="round" /></svg></Icon>
        <CardTitle>No DNS leaks</CardTitle>
        <CardSub>Name lookups go through the tunnel to the gateway, not to your ISP.</CardSub>
      </CreamCard>
      <CreamCard x={1260} y={Y} w={W} h={H} inAt={c3} out={b}>
<Icon><svg width={412} height={84}>
          <polyline points={spark.map((v, i) => `${i * 15},${v}`).join(" ")} fill="none" stroke={C.navy2} strokeWidth={3.5} strokeLinejoin="round"
            strokeDasharray={600} strokeDashoffset={600 * (1 - sparkDraw)} />
          {sparkDraw > 0.72 && <circle cx={19 * 15} cy={spark[19]} r={13} fill="none" stroke={C.critical} strokeWidth={3.5} />}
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
const AppHome: React.FC<{ w: number; h: number; on: number; secs: number; t: number; scale?: number }> = ({ w, h, on, secs, t, scale = 1 }) => {
  const r = 96 * scale;
  return (
    <div style={{ position: "absolute", inset: 0, background: `linear-gradient(160deg, ${C.sun1}, ${C.sun2} 40%, ${C.sun3} 75%, ${C.sun4})` }}>
      <div style={{ position: "absolute", left: 18 * scale, top: 16 * scale, display: "flex", alignItems: "center", gap: 10 * scale }}>
        <Mark size={34 * scale} />
        <span style={{ fontFamily: F.display, fontWeight: 700, fontSize: 21 * scale, color: C.ink1 }}>CapstoneVPN</span>
      </div>
      <div style={{ position: "absolute", left: 16 * scale, right: 16 * scale, top: 66 * scale, height: h - 210 * scale, borderRadius: 30 * scale,
        background: `linear-gradient(180deg, ${C.navy2}, ${C.navy0})`, overflow: "hidden" }}>
        <div style={{ position: "absolute", top: 22 * scale, left: 0, right: 0, textAlign: "center", fontFamily: F.ui, fontSize: 14 * scale, fontWeight: 600, color: C.nv2 }}>
          {on > 0.5 ? "Connected for" : "Not connected"}
        </div>
        <div style={{ position: "absolute", top: 42 * scale, left: 0, right: 0, textAlign: "center", fontFamily: F.display, fontWeight: 700, fontSize: 40 * scale, color: "#fff", fontVariantNumeric: "tabular-nums" }}>
          00:00:{String(secs).padStart(2, "0")}
        </div>
        <svg width={w - 32 * scale} height={h - 210 * scale} style={{ position: "absolute" }}>
          <OrbDefs />
          {on > 0.02 ? (
            <g transform={`translate(${(w - 32 * scale) / 2} ${(h - 210 * scale) / 2 + 44 * scale}) scale(${0.4 + 0.6 * on}) translate(${-(w - 32 * scale) / 2} ${-((h - 210 * scale) / 2 + 44 * scale)})`}>
              <Orb cx={(w - 32 * scale) / 2} cy={(h - 210 * scale) / 2 + 44 * scale} r={r} t={t * 1.6} glow={on} />
            </g>
          ) : (
            <circle cx={(w - 32 * scale) / 2} cy={(h - 210 * scale) / 2 + 44 * scale} r={r * 0.75} fill={C.navy3} />
          )}
          <circle cx={(w - 32 * scale) / 2} cy={(h - 210 * scale) / 2 + 44 * scale} r={r * 0.44} fill="#fff" opacity={0.95} />
        </svg>
        <div style={{ position: "absolute", left: 0, right: 0, top: (h - 210 * scale) / 2 + 14 * scale, textAlign: "center" }}>
          <div style={{ fontFamily: F.display, fontWeight: 700, fontSize: 40 * scale, color: C.navy1, lineHeight: 1 }}>{on > 0.5 ? "19.6" : "—"}</div>
          <div style={{ fontFamily: F.ui, fontWeight: 700, fontSize: 13 * scale, color: C.ink2 }}>Mb/s</div>
        </div>
      </div>
      {/* the app's chunky pill, centred on the hero card's bottom edge */}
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

/** The zoom into the laptop's orb, shared by the app shot and the end card so the hand-over is exact. */
const diveAt = (f: number) => prog(f, bar(S.end) - 30, bar(S.end), ease.inOut);

const AppShot: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.app), b = bar(S.end);
  const click = at(S.app, 3);
  const on = prog(f, click, click + 26);
  const onPhone = prog(f, click + BEAT, click + BEAT + 26);
  const secs = Math.max(0, Math.floor((f - click) / 60));
  const t = f / 60;
  // cursor glides to the laptop's Connect button and taps on the beat
  // after the tap the cursor slides off the button so it never sits on the label
  const cx = interpolate(f, [a + 6, click - 4, click + 12, click + 44], [1100, 655, 655, 1010], { ...clamp, easing: ease.inOut });
  const cy = interpolate(f, [a + 6, click - 4, click + 12, click + 44], [1000, 784, 784, 930], { ...clamp, easing: ease.inOut });
  const press = 1 - 0.18 * Math.max(0, 1 - Math.abs(f - click) / 6);
  // the shot leaves by flying into the laptop's orb, which becomes the end card's sun
  const dive = diveAt(f);
  return (
    <AbsoluteFill style={{ transformOrigin: "660px 586.25px", transform: `scale(${1 + dive * 9})` }}>
      <Caption text="One *tap.*" start={a + 2} out={b - 14} y={70} size={70} dark />
      {/* Windows laptop window: the hero card grows into it, then its content fades in */}
      <div style={{ position: "absolute", left: 230, top: 210, width: 860, height: 700, borderRadius: 22, overflow: "hidden", background: C.cream0,
        boxShadow: "0 50px 90px -40px rgba(70,25,0,.7)", opacity: prog(f, a + 18, a + 40, ease.inOut) }}>
        <div style={{ height: 40, background: "#f6efe4", display: "flex", alignItems: "center", padding: "0 18px", gap: 10, fontFamily: F.ui, fontSize: 15, color: C.ink2 }}>
          <span style={{ fontWeight: 700 }}>CapstoneVPN</span><span style={{ marginLeft: "auto", letterSpacing: 18 }}>– ▢ ✕</span>
        </div>
        <div style={{ position: "absolute", top: 40, left: 0, right: 0, bottom: 0 }}>
          <AppHome w={860} h={660} on={on} secs={secs} t={t} scale={1.25} />
        </div>
      </div>
      <Mono style={{ position: "absolute", left: 230, width: 860, top: 930, textAlign: "center", color: C.navy1, fontSize: 28 }}>Windows</Mono>
      {/* Android phone */}
      <div style={{ position: "absolute", left: 1260, top: 180, width: 400, height: 760, borderRadius: 56, background: C.navy0, padding: 14,
        boxShadow: "0 50px 90px -40px rgba(70,25,0,.7)" }}>
        <div style={{ position: "relative", width: "100%", height: "100%", borderRadius: 44, overflow: "hidden" }}>
          <AppHome w={372} h={732} on={onPhone} secs={Math.max(0, Math.floor((f - click - BEAT) / 60))} t={t + 0.7} scale={1.0} />
        </div>
      </div>
      <Mono style={{ position: "absolute", left: 1260, width: 400, top: 960, textAlign: "center", color: C.navy1, fontSize: 28 }}>Android</Mono>
      {/* cursor */}
      <svg width="40" height="40" viewBox="0 0 24 24" style={{ position: "absolute", left: cx, top: cy, transform: `scale(${press})`, transformOrigin: "0 0", filter: "drop-shadow(0 3px 4px rgba(0,0,0,.35))" }}>
        <path d="M3 2l7.5 19 2.6-7.7L21 10.6z" fill={C.navy1} stroke="#fff" strokeWidth={1.4} strokeLinejoin="round" />
      </svg>
      {f >= click && f < click + 24 && (
        <div style={{ position: "absolute", left: 660 - 60 * prog(f, click, click + 24), top: 791 - 60 * prog(f, click, click + 24), width: 120 * prog(f, click, click + 24), height: 120 * prog(f, click, click + 24),
          borderRadius: "50%", border: `3px solid ${C.orange}`, opacity: 1 - prog(f, click, click + 24) }} />
      )}
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   12. End card
   ------------------------------------------------------------------------- */
const EndCard: React.FC = () => {
  const f = useCurrentFrame();
  const a = bar(S.end);
  const t = f / 60;
  const mark = prog(f, a + 2, a + 24);
  const name = envelope(f, a + 8, 99999, 14);
  const credit = envelope(f, at(S.end, 6), 99999, 18);
  return (
    <AbsoluteFill>
      <svg width="1920" height="1080" style={{ position: "absolute" }}>
        <OrbDefs />
        {/* fades in over the app's zooming orb at the same size, then settles onto the horizon */}
        <g opacity={prog(f, a - 14, a)}>
          <Orb cx={interpolate(prog(f, a, a + 46, ease.inOut), [0, 1], [660, 960])} cy={interpolate(prog(f, a, a + 46, ease.inOut), [0, 1], [586.25, 1180])}
            r={f < a ? 120 * (1 + 9 * diveAt(f)) : interpolate(prog(f, a, a + 46, ease.inOut), [0, 1], [1200, 420])} t={t * 1.6} glow={interpolate(prog(f, a, a + 46), [0, 1], [1, 0.7])} />
        </g>
      </svg>
      <div style={{ position: "absolute", top: 300, left: 0, right: 0, display: "flex", alignItems: "center", justifyContent: "center", gap: 28 }}>
        <div style={{ transform: `scale(${0.7 + 0.3 * mark})`, opacity: Math.min(1, mark * 2) }}><Mark size={120} draw={mark} glow={14} /></div>
        <div style={{ fontFamily: F.display, fontWeight: 700, fontSize: 120, letterSpacing: "-0.04em", color: C.navy1, opacity: name.v, filter: `blur(${name.blur}px)` }}>CapstoneVPN</div>
      </div>
      <div style={{ position: "absolute", top: 500, left: 0, right: 0 }}>
        <Line words={words("Available now on *Windows* and *Android.*", at(S.end, 2), 6)} out={99999} size={64} color={C.navy1} accent={C.burnt} />
      </div>
      <div style={{ position: "absolute", top: 640, left: 0, right: 0, textAlign: "center", fontFamily: F.body, fontWeight: 500, fontSize: 28, color: C.navy2,
        opacity: credit.v, filter: `blur(${credit.blur}px)` }}>
        B.Tech capstone · Alok Kulkarni &amp; Manya Kapur
      </div>
    </AbsoluteFill>
  );
};

/* ----------------------------------------------------------------------------
   The cut
   ------------------------------------------------------------------------- */
/* ----------------------------------------------------------------------------
   The hero shape: one rounded rectangle that carries the film from shot to
   shot. The logo's navy tile grows into the handshake card, the card closes
   into the rekey disc, the disc drops into the gate pillar, the pillar opens
   into the middle cream card, and that card becomes the Windows app window.
   ------------------------------------------------------------------------- */
type Box = { x: number; y: number; w: number; h: number; r: number; cream: number };
const MARK: Box = { x: 425, y: 470, w: 140, h: 140, r: 46, cream: 0 };
const CARD: Box = { x: 370, y: 360, w: 1180, h: 520, r: 52, cream: 0 };
const DISC: Box = { x: 754, y: 434, w: 412, h: 412, r: 206, cream: 0 };
const PILLAR: Box = { x: 942, y: 470, w: 36, h: 270, r: 18, cream: 0 };
const MID: Box = { x: 710, y: 330, w: 500, h: 470, r: 40, cream: 1 };
const WIN: Box = { x: 230, y: 210, w: 860, h: 700, r: 22, cream: 1 };
const KEYS: [number, Box][] = [
  [bar(S.shake) - 12, MARK], [bar(S.shake) + 18, CARD],
  [bar(S.keys) - 10, CARD], [bar(S.keys) + 18, DISC],
  [bar(S.seal) - 10, DISC], [bar(S.seal) + 16, PILLAR],
  [bar(S.guard) - 10, PILLAR], [bar(S.guard) + 18, MID],
  [bar(S.app) - 10, MID], [bar(S.app) + 20, WIN],
];

const Hero: React.FC = () => {
  const f = useCurrentFrame();
  const first = KEYS[0][0], last = KEYS[KEYS.length - 1][0];
  if (f < first || f > last + 22) return null;
  let i = 0;
  while (i < KEYS.length - 2 && f > KEYS[i + 1][0]) i++;
  const [fa, A] = KEYS[i], [fb, B] = KEYS[i + 1];
  const p = prog(f, fa, fb, ease.inOut);
  const m = (k: keyof Box) => A[k] + (B[k] - A[k]) * p;
  const w = m("w"), h = m("h");
  return (
    <div style={{ position: "absolute", left: m("x"), top: m("y"), width: w, height: h, borderRadius: Math.min(m("r"), w / 2, h / 2),
      overflow: "hidden",
      boxShadow: `0 ${40 + 10 * m("cream")}px 80px -36px rgba(${m("cream") > 0.5 ? "150,60,0,.55" : "60,20,20,.75"}), 0 10px 26px -12px rgba(40,20,40,.35)` }}>
      <div style={{ position: "absolute", inset: 0, background: `linear-gradient(180deg, ${C.navy2}, ${C.navy0})` }} />
      <div style={{ position: "absolute", inset: 0, background: C.cream0, opacity: m("cream") }} />
    </div>
  );
};

export const Shots: React.FC = () => (
  <>
    <Hero />
    <Shot a={0} b={bar(S.riser)} push={0} cutOut>
      <Route />
      <Caption text="Every day, your traffic crosses networks *you don't control.*" start={14} out={bar(S.read)} step={6} y={170} />
      <Caption text="Anyone in between can *read it.*" start={bar(S.read) + 4} out={bar(S.built)} step={6} y={190} />
      <Caption text="So we built our own *VPN.*" start={bar(S.built) + 2} out={bar(S.scratch)} step={5} y={360} size={92} />
    </Shot>
    <Shot a={bar(S.scratch)} b={bar(S.riser)} push={0.02} cutOut>
      <AbsoluteFill style={{ justifyContent: "center" }}>
        <Line words={words("From *scratch.*", bar(S.scratch) + 8, 14)} out={bar(S.riser)} size={110} color={C.cream0} accent={C.sun2} />
      </AbsoluteFill>
    </Shot>
    <Shot a={bar(S.riser)} b={bar(S.drop)} cutIn cutOut>
      <Tunnel />
      <Caption text="Our own protocol, *from first principles.*" start={bar(S.riser) + 10} out={at(S.riser, 6.5)} step={5} y={200} />
    </Shot>
    <Shot a={bar(S.drop)} b={bar(S.shake)} push={0} cutIn><Reveal /></Shot>
    <Shot a={bar(S.shake)} b={bar(S.keys)}><Handshake /></Shot>
    <Shot a={bar(S.keys)} b={bar(S.seal)}><Rekey /></Shot>
    <Shot a={bar(S.seal)} b={bar(S.guard)}><Seal /></Shot>
    <Shot a={bar(S.guard)} b={bar(S.app)}><Guard /></Shot>
    <Shot a={bar(S.app)} b={bar(S.end)} cutOut><AppShot /></Shot>
    <Shot a={bar(S.end) - 14} b={999999} cutIn><EndCard /></Shot>
  </>
);
