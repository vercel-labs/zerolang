# shade/worley_cumulus_2d_f32@0.0.0

Evaluates seamless tileable 2D inverted Worley cellular billow noise (`1 - F1`) over a periodic `period × period` grid (`1..256`) with smoothstepped cumulus lobes and Schneider subtractive cloud erosion (`clamp((base_density - erosion_k * (1 - worley_inv)) * slope, 0, 1)`), using zero external `rodata`.

- `query`: readable 32-byte `[u:f32, v:f32, period:u32, seed:u32, base_density:f32, erosion_k:f32, slope:f32, reserved:f32]`.
- `out_res`: writable 16-byte `[cumulus:f32, worley_inv:f32, cell_f1:f32, eroded_density:f32]`.
- Returns `0` on valid `1 <= period <= 256`, `1` otherwise without writing `out_res`.
