# ui/ui_hit_rect@0.0.0

Returns 1 if `(px, py)` lies inside half-open rectangle `[rx, rx+rw) x [ry, ry+rh)` with `rw > 0 && rh > 0`, else 0.

## wasm32

Return `1` if `rw >s 0`, `rh >s 0`, `px >=s rx`, `(px - rx) <u rw`, `py >=s ry`, and `(py - ry) <u rh`, else `0`.

- ABI: `(px, py, rx, ry, rw, rh: i64) -> hit: i32`.
