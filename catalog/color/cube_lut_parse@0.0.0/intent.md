# color/cube_lut_parse

Parse an Adobe `.cube` 3D LUT text header at `[buf, buf+len)` (`0..4096`): skips comments (`#`), `TITLE`, `DOMAIN_MIN`, and `DOMAIN_MAX` lines, validates `LUT_3D_SIZE N` (`2 <= N <= 65`), and writes `[N, first_data_offset]` to `out[0..8)` returning `0` (or `-1` on malformed/incomplete header).
