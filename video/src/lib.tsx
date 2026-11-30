// Palette, type, easing and the shared pieces (captions, grain, logo).
// Colours are the app's "Sunrise" tokens from ui/theme.css.
import React from "react";
import { interpolate, Easing, staticFile, useCurrentFrame, random } from "remotion";
import { loadFont } from "@remotion/google-fonts/InstrumentSerif";

const serif = loadFont("italic", { weights: ["400"], subsets: ["latin"] });

export const C = {
  sun1: "#ffd451", sun2: "#ffb43a", sun3: "#ff9330", sun4: "#ff7438",
  cream0: "#fffcf6", cream1: "#fff5e6", cream2: "#ffeccf",
  navy0: "#0e1830", navy1: "#14213d", navy2: "#1c2c4f", navy3: "#283b62",
  night: "#070c1a",
  ink1: "#1c2133", ink2: "#5b6072",
  nv2: "#b9c3d8", nv3: "#7d89a6",
  orange: "#ff8a1f", orangeDeep: "#f2600c", burnt: "#9a3a06",
  ok: "#1f9d66", critical: "#e0414b",
};

export const F = {
  display: "Outfit, sans-serif",
  ui: "'Plus Jakarta Sans', sans-serif",
  mono: "'JetBrains Mono', monospace",
  serif: `${serif.fontFamily}, serif`,
};

export const FontFaces: React.FC = () => (
  <style>{`
    @font-face { font-family: "Outfit"; src: url("${staticFile("fonts/Outfit-Variable.ttf")}") format("truetype"); font-weight: 100 900; }
    @font-face { font-family: "Plus Jakarta Sans"; src: url("${staticFile("fonts/PlusJakartaSans-Variable.ttf")}") format("truetype"); font-weight: 200 800; }
    @font-face { font-family: "JetBrains Mono"; src: url("${staticFile("fonts/JetBrainsMono-Variable.ttf")}") format("truetype"); font-weight: 100 800; }
  `}</style>
);

export const ease = {
  out: Easing.bezier(0.16, 1, 0.3, 1), // expo-ish landing
  inOut: Easing.bezier(0.65, 0, 0.35, 1),
  in: Easing.bezier(0.55, 0, 1, 0.45),
};

/** 0→1 between frames a and b, clamped, eased. */
export const prog = (f: number, a: number, b: number, e = ease.out) =>
  interpolate(f, [a, b], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: e });

/**
 * Entrance/exit envelope. Text arrives fast, lands exactly and then holds
 * still (no creeping), and leaves fast.
 */
export const envelope = (f: number, inAt: number, outAt: number, inDur = 16, outDur = 9) => {
  const i = prog(f, inAt, inAt + inDur);
  const o = prog(f, outAt - outDur, outAt, ease.in);
  return { v: i * (1 - o), rise: (1 - i) * 26, blur: (1 - i) * 10 + o * 12, lift: o * -10 };
};

export type Word = { t: string; at: number; accent?: boolean; color?: string };

/**
 * A line of words laid out at its final text from the first frame; each word
 * fades, un-blurs and rises into place on its own cue.
 */
export const Line: React.FC<{
  words: Word[]; out: number; size: number; color: string; accent: string;
  weight?: number; align?: "center" | "left"; style?: React.CSSProperties;
}> = ({ words, out, size, color, accent, weight = 600, align = "center", style }) => {
  const f = useCurrentFrame();
  return (
    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: align === "center" ? "center" : "flex-start",
      gap: `0 ${size * 0.26}px`, fontFamily: F.display, fontWeight: weight, fontSize: size, lineHeight: 1.08,
      letterSpacing: "-0.03em", color, ...style }}>
      {words.map((w, i) => {
        const e = envelope(f, w.at, out);
        return (
          <span key={i} style={{
            display: "inline-block", opacity: e.v, filter: `blur(${e.blur}px)`,
            transform: `translateY(${Math.round(e.rise + e.lift)}px)`,
            ...(w.accent ? { fontFamily: F.serif, fontStyle: "italic", fontWeight: 400, letterSpacing: "-0.01em",
              color: w.color ?? accent, fontSize: size * 1.12, lineHeight: 0.96 } : {}),
          }}>{w.t}</span>
        );
      })}
    </div>
  );
};

/** Split "Fresh keys every *two minutes.*" into words with an accent run, one word per `step` frames. */
export const words = (text: string, start: number, step: number): Word[] => {
  const out: Word[] = [];
  let acc = false, i = 0;
  for (const raw of text.split(" ")) {
    let t = raw;
    const open = t.startsWith("*"); if (open) { acc = true; t = t.slice(1); }
    const close = t.endsWith("*"); if (close) t = t.slice(0, -1);
    out.push({ t, at: start + i * step, accent: acc });
    if (close) acc = false;
    i++;
  }
  return out;
};

/** Film grain + faint scanline noise, a new pattern every two frames. */
export const Grain: React.FC<{ opacity?: number }> = ({ opacity = 0.07 }) => {
  const f = useCurrentFrame();
  const seed = Math.floor(f / 2);
  return (
    <svg width="100%" height="100%" style={{ position: "absolute", inset: 0, mixBlendMode: "overlay", opacity, pointerEvents: "none" }}>
      <filter id={`g${seed}`}>
        <feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed={seed} stitchTiles="stitch" />
        <feColorMatrix type="saturate" values="0" />
      </filter>
      <rect width="100%" height="100%" filter={`url(#g${seed})`} />
    </svg>
  );
};

export const Vignette: React.FC<{ strength?: number }> = ({ strength = 0.55 }) => (
  <div style={{ position: "absolute", inset: 0, pointerEvents: "none",
    background: `radial-gradient(ellipse at 50% 45%, rgba(0,0,0,0) 45%, rgba(0,0,0,${strength}) 100%)` }} />
);

/** The app's mark: navy tile, orange "C" ring, gold core. */
export const Mark: React.FC<{ size: number; draw?: number; glow?: number }> = ({ size, draw = 1, glow = 0 }) => {
  const len = 2 * Math.PI * 8 * 0.72;
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" style={{ filter: glow ? `drop-shadow(0 0 ${glow}px rgba(255,155,47,.55))` : undefined }}>
      <rect x="1" y="1" width="30" height="30" rx="10" fill={C.navy1} />
      <path d="M21.5 10.2a8 8 0 1 0 0 11.6" fill="none" stroke="#ff9b2f" strokeWidth="3" strokeLinecap="round"
        strokeDasharray={len} strokeDashoffset={len * (1 - draw)} />
      <circle cx="16" cy="16" r={2.8 * Math.min(1, draw * 1.4)} fill="#ffc54d" />
    </svg>
  );
};

/** Deterministic pseudo-random in [0,1). */
export const rnd = (k: string | number) => random(`cvpn-${k}`);
