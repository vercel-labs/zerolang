# music/note_chord_classify@0.0.0

Classify a 12-bit pitch-class bitmask (`1..0xfff`, bit `k` = pitch class `k`) relative to `root` (`0..11`) by rotating right by `root` mod 12 and matching 12 canonical chord templates:

- `1` major (`{0,4,7}`), `2` minor (`{0,3,7}`), `3` dim (`{0,3,6}`), `4` aug (`{0,4,8}`), `5` sus2 (`{0,2,7}`), `6` sus4 (`{0,5,7}`), `7` maj7 (`{0,4,7,11}`), `8` min7 (`{0,3,7,10}`), `9` dom7 (`{0,4,7,10}`), `10` half-dim7 (`{0,3,6,10}`), `11` dim7 (`{0,3,6,9}`), `12` power5 (`{0,7}`), `0` unknown.
- Returns `-1` if `pitch_mask == 0`, `pitch_mask > 0xfff`, or `root > 11`.
