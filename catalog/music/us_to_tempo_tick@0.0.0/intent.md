# music/us_to_tempo_tick@0.0.0

Inverse of `music/tempo_tick_to_us`: given a validated piecewise-constant MIDI tempo map `entries[0..count)` (`{ u32 tick, u32 us_per_quarter }`, `1 <= count <= 256`, `entries[0].tick == 0`, strictly increasing ticks, `1 <= us_per_quarter <= 0xffffff`), `ppqn` (`1..32767`), and `target_us` (`u64`), write the corresponding MIDI tick (`u64` LE) to `out_tick[0..8)`.

- Returns `0` on success, `-1` on invalid tempo map or parameters (failing closed without writing `out_tick`).
