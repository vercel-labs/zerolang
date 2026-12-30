# music/scale_snap_notes@0.0.0

Snap `count` (`<= 1024`) MIDI note numbers (`u8`, `0..127`) in `notes[0..count)` in-place to the nearest pitch class in the 12-bit `scale_mask` (`1..0xfff`) transposed to `root` (`0..11`), breaking ties downward and staying within `0..127`.

- Pre-validates every `notes[i] <= 127` before modifying any byte (failing closed with `-1` if any note is `> 127`, `count > 1024`, `root > 11`, `scale_mask == 0`, or `scale_mask > 0xfff`).
- Returns `count` on success.
