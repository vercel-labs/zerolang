# gfx2d/fb_clear_u32@0.0.0

Fills `count` consecutive 32-bit BGRX8888 pixels at `dst` with `color`, returning `dst`.

## wasm32

Fills `count` (`<= 1024`) consecutive 32-bit BGRX8888 pixels at `dst` (`<= 61440`) with `color`, returning `dst`.

- ABI: `(dst: i32, count: i32, color: i32) -> dst_out: i32` (`wasm32-browser`, `mem_write`).
