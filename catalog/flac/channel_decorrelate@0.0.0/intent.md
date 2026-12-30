# flac/channel_decorrelate@0.0.0

In-place RFC 9639 §4.2 FLAC stereo channel decorrelation over `ch0[0..count)` and `ch1[0..count)` (`i32`, `count <= 1024`) for channel assignment `mode`:

- `0`: independent (no-op)
- `1`: left-side (`ch1[i] = ch0[i] - ch1[i]`)
- `2`: right-side (`ch0[i] = ch0[i] + ch1[i]`)
- `3`: mid-side (`m = ((i64)ch0[i] << 1) | (ch1[i] & 1); ch0[i] = (m + s) >> 1; ch1[i] = (m - s) >> 1`)
- Returns `count` on success, `-1` if `count > 1024` or `mode > 3` (failing closed without modifying buffers).
