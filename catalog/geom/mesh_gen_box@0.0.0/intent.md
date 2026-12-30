# geom/mesh_gen_box

Generates an axis-aligned 3D box mesh (8 vertices, 12 CCW outward-facing triangles = 36 `u32` indices) from half-extents `(hx, hy, hz)`.

## Behavior

- `extents_in` (12 bytes): `[hx, hy, hz]` (`f32`).
- `verts_out` (96 bytes): 8 `f32[3]` vertex positions where vertex `v` (`0..7`) has signs `((v&1)?+hx:-hx, (v&2)?+hy:-hy, (v&4)?+hz:-hz)`.
- `indices_out` (144 bytes): 36 `u32` triangle indices forming 6 closed outward CCW faces (`-Z, +Z, -Y, +Y, -X, +X`).
- Returns `0` on success (`1` on Wasm OOB/overlap).

## Determinism tier

Tier 1 (cross-ISA bit-exact): pure sign-bit flips and exact integer indices are bit-identical across `x86_64`, `arm64`, and `wasm32`.
