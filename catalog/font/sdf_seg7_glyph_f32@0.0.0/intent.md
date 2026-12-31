# font/sdf_seg7_glyph_f32@0.0.0

Evaluates the exact 2D signed distance field (SDF) and smooth Hermite anti-aliased alpha coverage of a 7-segment vector hex glyph (`0..15` = `'0'..'F'`, `16` = `'-'`, `17` = `' '`) using zero external font tables or `rodata`.

- `glyph_id`: integer glyph index (`0..17`; values `> 17` return status `1` without writing `out_res`).
- `query`: readable 16-byte `[px:f32, py:f32, stroke_r:f32, aa_width:f32]` in normalized glyph space (`px in [-0.6, 0.6]`, `py in [-1.0, 1.0]`).
- `out_res`: writable 8-byte `[dist:f32, alpha:f32]` (`alpha = smoothstep(0, 1, 0.5 - dist / (2 * max(aa_width, 1e-4)))`).
- Returns `0` on valid `glyph_id <= 17`, `1` otherwise.
