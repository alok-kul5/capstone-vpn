import React from "react";
import { AbsoluteFill, Audio, Composition, interpolate, staticFile, useCurrentFrame } from "remotion";
import { Dither, FontFaces, Grain, Vignette } from "./lib";
import { World } from "./world";
import { Shots } from "./shots";
import { DURATION, FPS } from "./timing";

const Film: React.FC<{ audio: boolean }> = ({ audio }) => {
  const f = useCurrentFrame();
  const out = interpolate(f, [DURATION - 40, DURATION - 4], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <AbsoluteFill style={{ background: "#070c1a", overflow: "hidden" }}>
      <FontFaces />
      <World />
      <Shots />
      <Vignette strength={0.42} />
      <Grain opacity={0.08} />
      <Dither />
      <AbsoluteFill style={{ background: "#070c1a", opacity: out }} />
      {audio && <Audio src={staticFile("music/mix.wav")} />}
    </AbsoluteFill>
  );
};

export const Root: React.FC = () => (
  <Composition id="Launch" component={Film} durationInFrames={DURATION} fps={FPS} width={1920} height={1080} defaultProps={{ audio: true }} />
);
