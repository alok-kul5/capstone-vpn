// The world behind every shot: pre-dawn night until the drop, then sunrise.
import React from "react";
import { AbsoluteFill, interpolate } from "remotion";
import { useFrame } from "./clock";
import { C, prog, ease, rnd } from "./lib";
import { bar, S } from "./timing";

/** Closed smooth blob path (Catmull-Rom through wobbling radii), like the app's orb. */
export const blobPath = (cx: number, cy: number, r: number, t: number, seed = 0, wob = 1) => {
  const n = 10;
  const pts: [number, number][] = [];
  for (let i = 0; i < n; i++) {
    const a = (i / n) * Math.PI * 2;
    const k = 1 + wob * (0.055 * Math.sin(3 * a + t * 0.9 + seed) + 0.035 * Math.sin(5 * a - t * 1.3 + seed * 2) + 0.02 * Math.sin(2 * a + t * 0.5));
    pts.push([cx + Math.cos(a) * r * k, cy + Math.sin(a) * r * k]);
  }
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < n; i++) {
    const p0 = pts[(i - 1 + n) % n], p1 = pts[i], p2 = pts[(i + 1) % n], p3 = pts[(i + 2) % n];
    const c1 = [p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6];
    const c2 = [p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6];
    d += `C${c1[0].toFixed(1)},${c1[1].toFixed(1)} ${c2[0].toFixed(1)},${c2[1].toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d + "Z";
};

/** The layered sunrise orb (four nested blobs, gold to deep orange). */
export const Orb: React.FC<{ cx: number; cy: number; r: number; t: number; glow?: number }> = ({ cx, cy, r, t, glow = 1 }) => (
  <g>
    <circle cx={cx} cy={cy} r={r * 1.9} fill="url(#orbGlow)" opacity={glow} />
    <path d={blobPath(cx, cy, r, t, 0)} fill="#f6d77a" />
    <path d={blobPath(cx, cy, r * 0.86, t * 1.1, 1.7)} fill={C.sun2} />
    <path d={blobPath(cx, cy, r * 0.72, t * 1.2, 3.1)} fill={C.sun3} />
    <path d={blobPath(cx, cy, r * 0.58, t * 1.3, 4.4)} fill={C.orange} />
  </g>
);

export const OrbDefs: React.FC = () => (
  <defs>
    <radialGradient id="orbGlow">
      <stop offset="0" stopColor="#ffb43a" stopOpacity="0.55" />
      <stop offset="0.55" stopColor="#ff9330" stopOpacity="0.18" />
      <stop offset="1" stopColor="#ff7438" stopOpacity="0" />
    </radialGradient>
  </defs>
);

export const World: React.FC = () => {
  const f = useFrame();
  const t = f / 60;
  // dawn builds through the riser, the sun floods in on the drop
  const dawn = prog(f, bar(S.riser), bar(S.drop), ease.in);
  // the sunrise opens as a circle from the centre, where the tunnel collapsed
  const bloom = prog(f, bar(S.drop) - 2, bar(S.drop) + 50);
  const day = prog(f, bar(S.drop), bar(S.drop) + 40);
  const gap = prog(f, bar(S.scratch) - 2, bar(S.scratch) + 12, ease.sym) * (1 - prog(f, bar(S.riser) - 6, bar(S.riser) + 8));
  const angle = 160 + Math.sin(t * 0.25) * 6;
  const stars = Array.from({ length: 70 }, (_, i) => {
    const x = rnd(`sx${i}`) * 1920, y = rnd(`sy${i}`) * 760;
    const tw = 0.35 + 0.65 * Math.abs(Math.sin(t * (0.6 + rnd(`st${i}`)) + i));
    return <circle key={i} cx={x} cy={y} r={0.8 + rnd(`sr${i}`) * 1.4} fill="#cfd8ee" opacity={tw * 0.55} />;
  });
  return (
    <AbsoluteFill>
      {/* night */}
      <AbsoluteFill style={{ background: `radial-gradient(ellipse at 50% 120%, ${C.navy2} 0%, ${C.navy0} 45%, ${C.night} 100%)` }} />
      <svg width="1920" height="1080" style={{ position: "absolute", opacity: (1 - day) * (1 - gap * 0.85) }}>{stars}</svg>
      {/* horizon glow rising through the build */}
      <AbsoluteFill style={{ opacity: dawn * (1 - day),
        background: `radial-gradient(ellipse 90% ${30 + dawn * 45}% at 50% 108%, rgba(255,147,48,${0.85 * dawn}) 0%, rgba(255,116,56,${0.35 * dawn}) 40%, rgba(20,33,61,0) 75%)` }} />
      {/* sunrise */}
      <AbsoluteFill style={{ opacity: bloom > 0 ? 1 : 0,
        WebkitMaskImage: `radial-gradient(circle at 50% 50%, #000 ${(bloom * 120).toFixed(1)}%, transparent ${(bloom * 120 + 28).toFixed(1)}%)`,
        maskImage: `radial-gradient(circle at 50% 50%, #000 ${(bloom * 120).toFixed(1)}%, transparent ${(bloom * 120 + 28).toFixed(1)}%)`,
        background: `linear-gradient(${angle}deg, ${C.sun1} 0%, ${C.sun2} 38%, ${C.sun3} 72%, ${C.sun4} 100%)` }} />
      <AbsoluteFill style={{ opacity: day * 0.5, mixBlendMode: "soft-light",
        background: `radial-gradient(circle at ${30 + Math.sin(t * 0.3) * 8}% ${22 + Math.cos(t * 0.21) * 5}%, #fff 0%, rgba(255,255,255,0) 55%)` }} />
      {/* soft light motes drifting up through the morning air, so no shot ever stands still */}
      <svg width="1920" height="1080" style={{ position: "absolute", opacity: day }}>
        {Array.from({ length: 14 }, (_, i) => {
          const speed = 14 + rnd(`ms${i}`) * 22, size = 10 + rnd(`mz${i}`) * 34;
          const y = 1160 - ((t * speed + rnd(`my${i}`) * 1300) % 1300);
          const x = rnd(`mx${i}`) * 1920 + Math.sin(t * 0.4 + i) * 26;
          return <circle key={i} cx={x} cy={y} r={size} fill="#fff6dc" opacity={0.1 + rnd(`mo${i}`) * 0.14} style={{ filter: `blur(${size * 0.35}px)` }} />;
        })}
      </svg>
      {/* the gap before "From scratch": near black */}
      <AbsoluteFill style={{ background: C.night, opacity: gap * 0.92 }} />
      {/* a flash on the drop */}
      <AbsoluteFill style={{ background: "#fff8e8", opacity: interpolate(f, [bar(S.drop), bar(S.drop) + 3, bar(S.drop) + 24], [0, 0.28, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }) }} />
    </AbsoluteFill>
  );
};
