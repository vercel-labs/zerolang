# img/vp8_mv_decode@0.0.0

Exact RFC 6386 §17.1 VP8 motion vector decoder (`read_mv`: row then column component using `mvpis_short`, `small_mvtree`, 10-bit long magnitude with implicit bit 3 when `(A & 0xfff0) == 0`, and `MVPsign`) backed by the exact RFC 6386 §7.3 boolean decoder state across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(in_buf, in_len, state_io[16], mv_probs[38], out_mv[4]) -> 0 | -1`
- `state_io[16]` (`4 × u32` LE, readwrite): `[0] byte_pos`, `[4] value (0..65535)`, `[8] range (0 = auto-init from in_buf[0..1], else 128..255)`, `[12] bit_count (0..7)` — 1:1 ABI-compatible with `img/vp8_bool_decode@0.0.0` and `img/vp8_coeff_tree_decode@0.0.0`.
- `mv_probs[38]` (`2 × 19` `u8`, each `1..255`): `[0..18]` row `MV_CONTEXT`, `[19..37]` column `MV_CONTEXT`.
- `out_mv[4]` (`2 × i16` LE): `[0] mv_row`, `[2] mv_col` in **eighth-pixel** units (`x << 1`, even values in `[-2046, +2046]`, matching RFC 6386 Appendix A / `libvpx` `read_mv_component`).
- Fails closed (`-1`, leaving `state_io` and `out_mv` unchanged) on `in_len > 1 MiB`, invalid boolean state (`range == 0 && in_len < 2`, `range` outside `128..255`, `bit_count > 7`, `byte_pos > in_len`, `value > 65535`), or any zero byte in `mv_probs[0..37]`.
