# shade/brdf_ggx_eval@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 1299 bytes, no `rodata.bin`.
- Inputs: `rdi` (`mat_pbr_v1`: 48 B: `albedo`, `f0` with `sheen` in lane 3, `(ax, ay, coat, coat_rough)`), `xmm0` (`v`), `xmm1` (`l`), `xmm2` (`n`), `xmm3` (`t`).
- Returns: `xmm0` (`brdf * ndotl`, `vec4f`, lane 3 zero), `xmm1` (`pdf`, `f32`, upper lanes zero).
- Clobbers: `rax`, `xmm0`..`xmm15`, `flags`.
- Stack: 96 bytes.
