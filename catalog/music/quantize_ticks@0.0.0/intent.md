# music/quantize_ticks@0.0.0

Quantize `count` (`<= 2048`) `u32` MIDI tick timestamps in-place to a regular `grid` (`1..65536` ticks) with `swing_pct` (`50..75`, shifting odd grid steps forward by `((swing_pct - 50) * grid) / 50`) and `strength_q8` (`0..256`, `256` = full snap).

- Blended output uses exact 64-bit arithmetic right shift `t + (((target - t) * strength_q8) >> 8)` for cross-architecture bit identity.
- Fails closed (`-1`) without modifying `ticks` on invalid parameters; otherwise returns `count`.
