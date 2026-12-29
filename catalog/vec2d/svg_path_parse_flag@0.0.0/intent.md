# svg_path_parse_flag@0.0.0

Parse one SVG elliptical-arc (`A`/`a`) single-bit flag (`'0'` or `'1'`) starting at `pos` (`0..4096`) in `src[0..len)` (`len` in `0..4096`). Skips leading ASCII whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`) and at most one optional comma plus trailing whitespace, then consumes exactly one `'0'` or `'1'` byte without requiring a following separator (handling packed SVG arc flags like `"0150"`). Returns `(flag << 16) | next_pos`, or `-1` on EOF or invalid byte.
