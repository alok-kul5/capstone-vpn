# Launch film

A 45 s, 3840×2160, 60 fps launch film for CapstoneVPN, built with Remotion (React rendered frame by frame).

The music is "Beyond Beliefs" by Ben Böhmer (song 2:42.8 onward, cut on its 124 BPM bar grid so the film's drop is the
song's drop). It's copyrighted and **not in this repo**: `work/` and `public/music/` are git-ignored. The film is
for playing to the judges. Don't upload it anywhere that matches audio (YouTube Content ID will flag it).

```
npm install
node scripts/analyze.mjs work/mono.raw        # tempo + per-bar loudness (decode the mp3 to 11025 Hz mono s16le first)
node scripts/make-audio.mjs work/source.mp3   # → public/music/mix.wav
npx remotion studio src/index.ts              # preview
```

## Final render (real motion blur)

Every output frame is sampled 4 times inside a 180° shutter (`src/clock.ts`, input prop `sub`), and ffmpeg averages
the samples in 16-bit. The dive into the laptop's orb, the fastest move in the film, is rendered again at 16 samples and
spliced in. Banding is removed at encode time (deband in 16-bit, then 8-bit with error-diffusion dither); no grain.

```
npx remotion render src/index.ts Launch work/sub4.mp4 --scale=2 --frames=0-9343 --props='{"audio":false,"sub":4}' --muted --crf=8 --x264-preset=veryfast --pixel-format=yuv444p --image-format=png
npx remotion render src/index.ts Launch work/dive16.mp4 --scale=2 --frames=37376-38175 --props='{"audio":false,"sub":16}' --muted --crf=8 --x264-preset=veryfast --pixel-format=yuv444p --image-format=png
npx remotion render src/index.ts Launch work/tail4.mp4 --scale=2 --frames=9544-10795 --props='{"audio":false,"sub":4}' --muted --crf=8 --x264-preset=veryfast --pixel-format=yuv444p --image-format=png
sh scripts/finish.sh                          # average, splice, deband, encode, mux → out/capstonevpn-launch-4k.mp4 + 1080p copy
```

- `src/timing.ts`: the bar grid and the scene boundaries. `src/clock.ts`: the film clock (sub-frame samples).
- `src/world.tsx`: night → sunrise background and the app's blob orb. `src/shots.tsx`: every shot. One navy/cream
  shape (the "hero") morphs from scene to scene, and each scene's content is pinned to it, so nothing snaps into place.
- `scripts/make-audio.mjs`: a muffled low-pass on the opening that opens up into the build (no filter on the drop), a
  closing low-pass on the end card, and a soft, EQ'd effects layer (riser, three whooshes, ticks, blips, sub drops, end
  chime). Its scene table must match `src/timing.ts`.
- Numbers on screen are measured ones: 19.6 Mbit/s through the app, 2–4 ms ping, 120 s rekey, 148/92 B handshake.
