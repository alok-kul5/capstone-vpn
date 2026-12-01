// The film's clock. Everything is placed on the bar grid of the music cut.
// "Beyond Beliefs" runs at 124 BPM (scripts/analyze.mjs); the cut starts on
// song bar 84 (162.84 s), so film bar 8 is the song's big drop (bar 92).
export const FPS = 60;
export const BPM = 124;
export const BEAT = (60 / BPM) * FPS; // 29.03 frames
export const BAR = BEAT * 4; // 116.13 frames

/** Frame of film bar `n` (fractions are beats / 4). */
export const bar = (n: number) => Math.round(n * BAR);
/** Frame of beat `b` inside film bar `n`. */
export const at = (n: number, b = 0) => Math.round(n * BAR + b * BEAT);

export const SONG_START_S = 162.84; // song bar 84
export const FILM_BARS = 22;
export const TAIL = Math.round(2.4 * FPS);
export const DURATION = bar(FILM_BARS) + TAIL; // ~45 s

// Scene boundaries (film bars)
export const S = {
  open: 0, // traffic in the open
  read: 2, // anyone can read it
  built: 4, // so we built our own VPN
  scratch: 5, // the gap: from scratch
  riser: 6, // the tunnel forms
  drop: 8, // sunrise + name
  shake: 9.5, // handshake
  keys: 11.5, // rekey every 2 minutes
  seal: 13.5, // sealed, replays refused
  guard: 15.5, // kill switch, DNS, ML
  app: 18.5, // the app (the guard rails get three bars so all three cards can be read)
  end: 20.5, // available now
} as const;
