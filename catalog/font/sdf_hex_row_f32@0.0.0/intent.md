# font/sdf_hex_row_f32@0.0.0

Evaluates the exact 2D signed distance field (SDF) and smooth Hermite anti-aliased alpha coverage of an `n_digits` (`1..16`) uppercase hexadecimal 7-segment readout for a 64-bit unsigned integer `(val_lo, val_hi)` placed left-to-right at horizontal centers `x = 0, char_step, 2*char_step, ..., (n_digits - 1)*char_step`.

- `row_desc`: readable 36-byte descriptor `[val_lo:u32, val_hi:u32, n_digits:u32, reserved:u32, px:f32, py:f32, char_step:f32, stroke_r:f32, aa_width:f32]`.
- `out_res`: writable 8-byte `[dist:f32, alpha:f32]`.
- Returns `0` on valid `1 <= n_digits <= 16`, `1` otherwise without writing `out_res`.
