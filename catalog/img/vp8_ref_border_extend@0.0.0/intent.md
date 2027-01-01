# img/vp8_ref_border_extend@0.0.0

Exact RFC 6386 / `libvpx` `extend_plane` reference frame border replication for VP8 Y, U, and V planes (supports both symmetric macroblock borders and asymmetric cropped borders for non-multiple-of-16 dimensions) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(plane, plane_len, cfg[32]) -> 0 | -1`
- `plane` (`*mut u8`, `plane_len <= 16 MiB`): strided 8-bit luma or chroma reference plane with surrounding border storage.
- `cfg[32]` (`8 × u32` LE):
  - `[0]` `stride` (`1..4096`)
  - `[4]` `origin_off` (byte offset of visible pixel `(0, 0)`)
  - `[8]` `width` (`1..4096`, visible plane width)
  - `[12]` `height` (`1..4096`, visible plane height)
  - `[16]` `ext_l` (`0..64`, left border columns)
  - `[20]` `ext_r` (`0..64`, right border columns)
  - `[24]` `ext_t` (`0..64`, top border rows)
  - `[28]` `ext_b` (`0..64`, bottom border rows)
- Replicates column `0` into `[−ext_l .. −1]` and column `width−1` into `[width .. width+ext_r−1]` for every row `0..height−1`, then copies full extended row `0` into top `ext_t` rows and row `height−1` into bottom `ext_b` rows.
- Fails closed (`-1`, leaving `plane` untouched) on out-of-range dimensions, `ext_l + width + ext_r > stride`, or any wraparound / out-of-bounds plane window.
