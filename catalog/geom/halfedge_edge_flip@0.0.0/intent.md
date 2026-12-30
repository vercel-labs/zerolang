# geom/halfedge_edge_flip

Flips an interior shared half-edge `edge_idx` between two adjacent triangles in-place in a compact half-edge mesh table.

## Behavior

- `he_buf` (`n_he * 16` bytes, read-write): array of `n_he` half-edges, each 16 bytes `[vert: u32, next: u32, twin: u32, face: u32]` (`0xFFFFFFFF` = boundary sentinel).
- `n_he` (`u32`, `0..16384`): total half-edges in `he_buf`.
- `edge_idx` (`u32`): index of half-edge `e` to flip.
- Validates `e < n_he`, `t = he[e].twin < n_he` (non-boundary), `e1 = he[e].next < n_he`, `e2 = he[e1].next < n_he`, `t1 = he[t].next < n_he`, `t2 = he[t1].next < n_he`, and triangle closure (`he[e2].next == e && he[t2].next == t`).
- Rewires `e` and `t` to connect opposite vertices `c = he[e2].vert` and `d = he[t2].vert` in-place, updating `vert`, `next`, and `face` pointers.
- Returns `0` on success, `1` on boundary/invalid topology (without modifying `he_buf`).

## Determinism tier

Tier 1 (cross-ISA bit-exact): pure integer topology operation, bit-identical across `x86_64`, `arm64`, and `wasm32`.
