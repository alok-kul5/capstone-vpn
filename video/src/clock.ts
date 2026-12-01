// The film clock. For the final render every output frame is sampled SUB
// times inside a 180° shutter (half a frame) and the samples are averaged
// in ffmpeg, which gives real motion blur. With SUB = 1 (studio, stills)
// it is the plain frame number.
import { getInputProps, useCurrentFrame } from "remotion";

const props = getInputProps() as { sub?: number };
export const SUB = Math.max(1, Math.round(Number(props.sub ?? 1)));
export const SHUTTER = 0.5;

/** Film frame at this sample: fractional while sub-sampling. */
export const useFrame = () => {
  const j = useCurrentFrame();
  if (SUB === 1) return j;
  const n = Math.floor(j / SUB);
  return n + ((j - n * SUB + 0.5) / SUB - 0.5) * SHUTTER;
};
