# geom/halfedge_build_twins

Resolves opposite `twin` half-edge pointers across a compact half-edge table (`[vert, next, twin, face]` x 16 bytes each), marking unmatched boundary edges with `0xFFFFFFFF`.

## Behavior

- `he_buf` (`n_he * 16` bytes, read-write): array of `n_he` half-edges (`0..256`).
- `n_he` (`u32`, `0..256`).
- Validates every `he[i].next < n_he` (returns `0xFFFFFFFF` on malformed `next` or `n_he > 256` or Wasm OOB).
- Initializes all `he[i].twin = 0xFFFFFFFF`, then pairs every opposing half-edge `(u -> v)` with `(v -> u)`.
- Returns the number of matched interior twin pairs (`0..128`).

## Determinism tier

Tier 1 (cross-ISA bit-exact): pure integer topology resolution, bit-identical across `x86_64`, `arm64`, and `wasm32`.
