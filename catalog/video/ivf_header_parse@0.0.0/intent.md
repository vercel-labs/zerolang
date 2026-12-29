# ivf_header_parse@0.0.0

Parse a 32-byte IVF video container file header from `src[0..len)` (`len` in `0..4096`). Validates `len >= 32`, `"DKIF"` signature, `version == 0`, `header_len == 32`, and non-zero `width`, `height`, `timebase_den`, and `timebase_num`. On success writes `[fourcc_u32, width_u32, height_u32, timebase_den_u32, timebase_num_u32, frame_count_u32]` (24 bytes LE) to `out[0..24)` and returns `0`; returns `-1` on invalid or truncated input.
