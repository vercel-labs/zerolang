# rast/tri_raster_z@0.0.0

Rasterizes a screen-space triangle using Pineda half-space edge functions with watertight top-left fill tie-breaking, z-buffer testing (`z < zbuf`), and perspective-correct RGBA8 color interpolation. Front-facing triangles have positive signed screen area `(x1 - x0)*(y2 - y0) - (y1 - y0)*(x2 - x0) > 0`.

## wasm32

Pineda half-space triangle rasterizer with top-left fill tie-breaking, z-buffer testing (`z < zbuf`), and perspective-correct RGBA8 interpolation (`w*h <= 1024`, pointers `<= 61440`).

- ABI: `(rgba_buf, zbuf, screen_tri, w, h: i32) -> pixels_written: i32` (`wasm32-browser`, `mem_write`).
