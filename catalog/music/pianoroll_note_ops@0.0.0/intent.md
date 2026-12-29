# music/pianoroll_note_ops@0.0.0

Apply piano-roll editing operations in-place to `count` (`<= 256`) 16-byte MIDI note structs `{ u32 start_tick, u32 dur_tick, u8 pitch, u8 velocity, u8 channel, u8 flags, u32 reserved }`:

- Transposes each note's `pitch` by signed `delta_pitch` (`-127..+127`, passed as signed 32-bit integer) clamped to `0..127`.
- Scales non-zero `velocity` by `vel_scale_q8 / 256` (`0..512`) clamped to `1..127` (leaving velocity `0` unchanged).
- When `clamp_overlap == 1`, trims each note's `dur_tick` so it does not extend past any subsequent note `j > i` sharing `(pitch, channel)` with `start_tick >= notes[i].start_tick`.
- Fails closed (`-1`) without modifying `notes` on invalid parameters; otherwise returns `count`.
