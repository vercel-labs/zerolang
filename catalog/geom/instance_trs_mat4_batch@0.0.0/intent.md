# geom/instance_trs_mat4_batch

Converts a batch of `count` instancing TRS records `(tx,ty,tz, qx,qy,qz,qw, sx,sy,sz)` into column-major `4x4` `f32` transformation matrices `M = T * R(normalize(q)) * S`.

## Behavior

- `trs_in` (`count * 40` bytes, 4-byte aligned): packed TRS records `[tx,ty,tz, qx,qy,qz,qw, sx,sy,sz]`.
- `mats_out` (`count * 64` bytes, 4-byte aligned): packed column-major `4x4` `f32` matrices.
- `count` (`u32`, `0..65536`; `<= 512` on Wasm32 1-page memory): number of instances.
- Zero-length quaternions fall back cleanly to identity rotation `(0, 0, 0, 1)`.
- Returns `0` on success (`1` on Wasm32 OOB/overlap/oversized count).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
