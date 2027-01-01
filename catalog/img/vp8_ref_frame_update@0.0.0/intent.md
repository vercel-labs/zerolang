# img/vp8_ref_frame_update@0.0.0

Exact RFC 6386 §9.7 / §9.8 VP8 reference frame pool manager (`LAST`, `GOLDEN`, `ALTREF`, and active decode slot `CUR` across a 4-buffer frame pool `0..3`) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(state_io[16], flags) -> 0 | -1`
- `state_io[16]` (`4 × u32` LE, readwrite): `[0] last_idx`, `[4] golden_idx`, `[8] altref_idx`, `[12] cur_idx` (each `0..3`).
- `flags` (`0..0x3ff`):
  - bit `0`: `is_keyframe` (`1` resets `LAST = GOLDEN = ALTREF = cur_idx`; `0` runs inter-frame updates)
  - bit `1`: `refresh_last`
  - bit `2`: `refresh_golden`
  - bit `3`: `refresh_altref`
  - bits `4..5`: `copy_to_golden` (`0`=none, `1`=from `LAST`, `2`=from `ALTREF`, `3`=invalid on inter-frame)
  - bits `6..7`: `copy_to_altref` (`0`=none, `1`=from `LAST`, `2`=from `GOLDEN`, `3`=invalid on inter-frame)
  - bits `8..9`: `sign_bias_golden`, `sign_bias_altref` (validated range `0..1`)
- Inter-frame update order matches `libvpx` `swap_frame_buffers` (`copy_to_arf -> copy_to_gf -> refresh_golden -> refresh_altref -> refresh_last`), then allocates the lowest free pool index in `{0..3} \ {last, golden, altref}` as the next `cur_idx`.
- Fails closed (`-1`, leaving `state_io` unchanged) on `flags > 0x3ff`, any slot index `> 3`, or `copy_to_golden == 3` / `copy_to_altref == 3` on an inter-frame.
