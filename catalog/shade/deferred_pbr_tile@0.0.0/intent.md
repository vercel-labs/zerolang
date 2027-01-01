# shade/deferred_pbr_tile@0.0.0

Deferred physically-based lighting pass over a tiled 32-byte-per-pixel G-buffer (`<= 32 KiB` G-buffer + `<= 16 KiB` linear HDR `rgba32f` output + `<= 2 KiB` light table `<= 64 KiB` tiled contract).

## Behavior

- Reads each pixel in `[0..tile_w) × [0..tile_h)` from `gbuf` (`[depth, nx, ny, nz, albedo_r, albedo_g, albedo_b, material_u32]`).
- Empty pixels (`depth >= 1.0f`) receive the configured `sky_rgba` background color.
- Valid geometry pixels (`depth < 1.0f`) reconstruct world position `P` and unit view direction `V` from the tile camera ray basis (`pass_cfg`, 112 bytes), unpack `material_u32` (`metallic`, `roughness`, `ao`, `clearcoat` as `u8 / 255.0`), initialize ambient radiance `ambient_rgb * albedo * ao`, and accumulate up to 32 typed lights (`light_v1`, 64 bytes each):
  - `type = 0` (directional): matches `shade/light_dir_eval@0.0.0`
  - `type = 1` (point): matches `shade/light_point_eval@0.0.0`
  - `type = 2` (spot): matches `shade/light_spot_eval@0.0.0`
- Surface shading evaluates isotropic height-correlated Smith-GGX specular with Schlick Fresnel (`shade/fresnel_schlick@0.0.0`), energy-conserving diffuse, and dielectric GGX clearcoat (`cc_rough = 0.1`), matching `shade/brdf_ggx_eval@0.0.0`.
- Writes linear HDR `[r, g, b, 1.0f]` (`rgba32f`) to `out_rgba32f` and returns the count of shaded geometry pixels (`0..1024`; `-1` on Wasm32 invalid/OOB arguments).
