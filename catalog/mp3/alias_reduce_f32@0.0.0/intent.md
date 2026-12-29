# mp3/alias_reduce_f32@0.0.0

Apply the ISO/IEC 11172-3 Layer III 8-butterfly antialiasing filter in-place across adjacent 18-sample subbands in `xr[0..total_lines)`.

- Validates `total_lines >= 18` and `total_lines <= 576`.
- For each boundary `b = 18, 36, ...` with `b + 8 <= total_lines` and `i in 0..7`, updates `xr[b - 1 - i] = bu * cs[i] - bd * ca[i]` and `xr[b + i] = bd * cs[i] + bu * ca[i]`.
- Returns the number of boundaries processed, or `-1` on invalid `total_lines`.
