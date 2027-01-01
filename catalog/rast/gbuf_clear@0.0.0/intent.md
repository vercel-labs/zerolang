# rast/gbuf_clear@0.0.0

Clears a tiled 32-byte-per-pixel G-buffer (`count_pixels <= 2048`, `<= 64 KiB`) to its empty/sky state: `depth = 1.0f` (`0x3f800000`), `normal = (0, 0, 0)`, `albedo = (0, 0, 0)`, and `material = 0`. Returns `count_pixels` (or `-1` on Wasm32 out-of-bounds / over-capacity arguments).

## Pixel layout (32 bytes)

- `+0`: `depth` (`f32`, cleared to `1.0f` / `0x3f800000`)
- `+4..+15`: `normal` (`nx, ny, nz` as `f32[3]`, cleared to `0`)
- `+16..+27`: `albedo` (`r, g, b` as `f32[3]`, cleared to `0`)
- `+28`: `material` (`u32`, packed `metallic|roughness|ao|clearcoat` bytes, cleared to `0`)
