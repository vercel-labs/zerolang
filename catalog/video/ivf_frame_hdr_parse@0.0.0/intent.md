# ivf_frame_hdr_parse@0.0.0

Parse a 12-byte IVF frame header (`frame_size_u32_le`, `pts_u64_le`) from `src[0..len)` (`len` in `0..4096`). Validates `len >= 12` and `12 + frame_size <= len` (preventing truncated frame reads). Writes `[frame_size_u64, pts_u64]` (16 bytes LE) to `out[0..16)` and returns `0`; returns `-1` on truncated or invalid input.
