# music/tempo_tick_to_us@0.0.0

Integrate a piecewise-constant MIDI tempo map `entries[0..count)` (`{ u32 tick, u32 us_per_quarter }`, 8 bytes each) to convert `target_tick` at `ppqn` ticks per quarter note into elapsed microseconds (`u64` LE written to `out[0..8]`).

- Validates `1 <= count <= 256`, `1 <= ppqn <= 32767`, `entries[0].tick == 0`, strictly increasing `entries[k].tick`, and `1 <= entries[k].us_per_quarter <= 16777215`.
- Writes `out[0..8]` and returns `0` on success, or `-1` without modifying `out` on invalid input.
