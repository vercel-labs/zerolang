# shade/light_grid_2d_f32@0.0.0

Accumulates up to `256` dynamic 2D point lights into a `gw × gh` (`1..256 × 1..256`) linear `float32` HDR (`RGBA32F`) spatial light grid (`grid_hdr`), using smooth C¹ Frostbite distance windowing (`win = max(0, 1 - d^2 / max(radius^2, 1e-4))`, `att = intensity * win^2 / (1 + max(falloff_k, 0) * d^2)`) evaluated at cell centers `(gx + 0.5, gy + 0.5)`, adding `[lr*att, lg*att, lb*att, att]` to each cell with zero external `rodata`.

- `lights`: readable `n_lights * 32` bytes (`[lx, ly, lr, lg, lb, radius, falloff_k, intensity]` per light).
- `grid_hdr`: `readwrite` `gw * gh * 16` bytes (`RGBA32F`).
- Returns `n_lights` applied (`0` if any dimension is `0` or exceeds `256`).
