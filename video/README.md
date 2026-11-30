# Launch film

A 43 s, 1920×1080, 60 fps launch film for CapstoneVPN, built with Remotion (React rendered frame by frame).

The music is "Beyond Beliefs" by Ben Böhmer (song 2:42.8–3:21, cut on its 124 BPM bar grid so the film's drop is the
song's drop). It's copyrighted and **not in this repo**: `work/` and `public/music/` are git-ignored. The film is
for playing to the judges. Don't upload it anywhere that matches audio (YouTube Content ID will flag it).

```
npm install
node scripts/analyze.mjs work/mono.raw        # tempo + per-bar loudness (decode the mp3 to 11025 Hz mono s16le first)
node scripts/make-audio.mjs work/source.mp3   # → public/music/mix.wav
npx remotion studio src/index.ts              # preview
npx remotion render src/index.ts Launch out/master.mp4 --crf=6 --x264-preset=fast --audio-codec=aac --audio-bitrate=320k
ffmpeg -i out/master.mp4 -c:v libx264 -preset slow -crf 18 -tune grain -x264-params aq-mode=3 -pix_fmt yuv420p -c:a copy -movflags +faststart out/capstonevpn-launch.mp4
```

- `src/timing.ts`: the bar grid and the scene boundaries.
- `src/world.tsx`: night → sunrise background and the app's blob orb. `src/shots.tsx`: every shot.
- `scripts/make-audio.mjs`: filter passes on the music (a muffled low-pass on the opening, a high-pass thinning the build, a
  dip before the drop, a closing low-pass on the end card) and a synthesised effects layer (white-noise bed, riser,
  whooshes, ticks, blips, sub drops, end chime).
- Numbers on screen are measured ones: 19.6 Mbit/s through the app, 2–4 ms ping, 120 s rekey, 148/92 B handshake.
