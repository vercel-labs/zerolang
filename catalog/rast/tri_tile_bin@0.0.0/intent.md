# rast/tri_tile_bin@0.0.0

Bins up to 256 screen-space triangles (provided as 64-byte `rast/tri_edge_setup@0.0.0` edge/bounding-box records) into a uniform grid of up to `16 × 16 = 256` square screen tiles (`tile_size ∈ [1, 64]`, `<= 32 KiB` bin table + `<= 16 KiB` edge table `<= 64 KiB` tiled contract).

## Behavior

- Clears each tile's `count` and `overflow` counters to `0`.
- Skips back-facing or degenerate triangles (`area2 <= 0`) and off-screen triangles.
- Projects each triangle's clamped screen-space AABB onto overlapping tiles `[tx0..tx1] × [ty0..ty1]` and applies conservative Pineda half-space trivial-reject corner tests (`A_k * cx + B_k * cy + C_k < 0` using the tile corner maximizing each edge function `k ∈ {0, 1, 2}`).
- Appends each surviving triangle index (`u16`) to the tile's 128-byte `tile_bin_v1` record (`[count: u32, overflow: u32, tri_ids: u16[60]]`), saturating safely into `overflow` when a tile exceeds 60 triangles.
- Returns total triangle-tile bin entries written (`0..15360`; `-1` on Wasm32 invalid or out-of-bounds arguments).
