# geom/mesh_loft_rings

Generates welded triangle strip indices lofting `n_rings` closed 3D cross-section rings of `ring_len` vertices each (`2 * (n_rings - 1) * ring_len` triangles).

## Behavior

- `indices_out` (`max_tris * 12` bytes): output `u32[3]` triangle indices.
- `n_rings` (`u32`, `2..64`), `ring_len` (`u32`, `3..64`), `max_tris` (`u32`, `0..8192`).
- For each ring `r = 0 .. n_rings - 2` and segment `k = 0 .. ring_len - 1` (`nk = (k + 1) % ring_len`), emits two CCW triangles `(r*L + k, r*L + nk, (r+1)*L + nk)` and `(r*L + k, (r+1)*L + nk, (r+1)*L + k)`.
- Returns `0` on success, `1` on invalid counts, capacity overflow, or Wasm OOB.

## Determinism tier

Tier 1 (cross-ISA bit-exact): pure integer index generation, bit-identical across `x86_64`, `arm64`, and `wasm32`.
