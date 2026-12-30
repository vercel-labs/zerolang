# phys/aabb2d_overlap_mtv@0.0.0

Tests two 2D integer AABBs `{x, y, w, h}` for overlap and writes the minimum translation vector `(dx, dy)` separating `a` from `b` into `mtv`.

## wasm32

Tests two 2D integer AABBs `{x, y, w, h}` at `a`, `b` (`<= 61440`) and writes `(dx, dy)` into `mtv` (`<= 61440`), returning `1` on overlap else `0`.

- ABI: `(a: i32, b: i32, mtv: i32) -> hit: i32` (`wasm32-browser`, `mem_write`).
