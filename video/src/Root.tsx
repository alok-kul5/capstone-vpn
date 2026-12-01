import React from "react";
import { AbsoluteFill, Audio, Composition, Easing, interpolate, staticFile } from "remotion";
import { SUB, useFrame } from "./clock";
import { FontFaces, Vignette } from "./lib";
import { World } from "./world";
import { Shots } from "./shots";
import { DURATION, FPS } from "./timing";

const Film: React.FC<{ audio: boolean }> = ({ audio }) => {
  const f = useFrame();
  const out = interpolate(f, [DURATION - 44, DURATION - 2], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: Easing.bezier(0.45, 0, 0.55, 1) });
  return (
    <AbsoluteFill style={{ background: "#070c1a", overflow: "hidden" }}>
      <FontFaces />
      <World />
      <Shots />
            <Vignette strength={0.42} />
      <AbsoluteFill style={{ background: "#070c1a", opacity: out }} />
      {audio && <Audio src={staticFile("music/mix.wav")} />}
    </AbsoluteFill>
  );
};

export const Root: React.FC = () => (
  <Composition id="Launch" component={Film} durationInFrames={DURATION * SUB} fps={FPS} width={1920} height={1080} defaultProps={{ audio: true }} />
);
