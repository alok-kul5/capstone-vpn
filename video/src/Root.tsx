import React from "react";
import { AbsoluteFill, Audio, Composition, interpolate, staticFile } from "remotion";
import { SUB, useFrame } from "./clock";
import { FontFaces, Vignette } from "./lib";
import { World } from "./world";
import { Shots } from "./shots";
import { DURATION, FPS, bar, S } from "./timing";

const Film: React.FC<{ audio: boolean }> = ({ audio }) => {
  const f = useFrame();
  const out = interpolate(f, [DURATION - 40, DURATION - 4], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <AbsoluteFill style={{ background: "#070c1a", overflow: "hidden" }}>
      <FontFaces />
      <World />
      <Shots />
      {/* lighter on the cream end card, where a dark vignette reads as dirt */}
      <Vignette strength={0.42 - 0.38 * interpolate(f, [bar(S.end) - 34, bar(S.end) - 12], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" })} />
      <AbsoluteFill style={{ background: "#070c1a", opacity: out }} />
      {audio && <Audio src={staticFile("music/mix.wav")} />}
    </AbsoluteFill>
  );
};

export const Root: React.FC = () => (
  <Composition id="Launch" component={Film} durationInFrames={DURATION * SUB} fps={FPS} width={1920} height={1080} defaultProps={{ audio: true }} />
);
