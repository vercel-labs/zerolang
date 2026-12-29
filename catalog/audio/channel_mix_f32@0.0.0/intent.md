# audio/channel_mix_f32@0.0.0

Mix `frames` (`<= 512`) interleaved `f32` audio frames from `in_ch` (`1..8`) channels in `src` to `out_ch` (`1..8`) channels in `dst` using the row-major `out_ch * in_ch` gain matrix in `matrix` (`64` `f32` slots).

- `dims` packs `(frames << 8) | (in_ch << 4) | out_ch`.
- Validates `1 <= in_ch <= 8`, `1 <= out_ch <= 8`, `frames <= 512`, `dst_len == frames * out_ch`, and `src_len == frames * in_ch`.
- Fails closed (`-1`) without modifying `dst` on invalid dimensions or mismatched buffer lengths; otherwise returns `frames`.
