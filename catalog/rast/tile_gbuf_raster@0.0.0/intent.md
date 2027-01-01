# rast/tile_gbuf_raster@0.0.0

Per-tile G-buffer rasterizer (`<= 32 KiB` G-buffer + `<= 32 KiB` triangle table `<= 64 KiB` tiled contract). Rasterizes all triangles listed in a 128-byte `tile_bin_v1` bin record into a single screen tile's 32-byte-per-pixel G-buffer (`[depth, nx, ny, nz, albedo_r, albedo_g, albedo_b, material_u32]`), using Pineda half-space edge functions with watertight top-left fill tie-breaking, z-buffer testing (`z < gbuf.depth`), perspective-correct unit normal interpolation, perspective-correct linear albedo interpolation clamped to `[0, 1]`, and per-triangle packed PBR material storage.

## Triangle layout (`gbuf_tri_v1`, 128 bytes)

- Vertex 0 (`+0..+39`): `[x0, y0, z0, inv_w0, nx0, ny0, nz0, r0, g0, b0]` (`f32[10]`)
- Vertex 1 (`+40..+79`): `[x1, y1, z1, inv_w1, nx1, ny1, nz1, r1, g1, b1]` (`f32[10]`)
- Vertex 2 (`+80..+119`): `[x2, y2, z2, inv_w2, nx2, ny2, nz2, r2, g2, b2]` (`f32[10]`)
- Material (`+120..+127`): `[material_u32, pad_u32]`
