# geom/sdf_round_box@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 91 bytes, no `rodata.bin`.
- Inputs: `xmm0` (`p` as `vec4f`), `xmm1` (`half_extents` as `vec4f`), `xmm2` (`radius` as `f32`).
- Returns: `xmm0` (`signed_dist` in lane 0, upper lanes zero).
- Clobbers: `rax`, `xmm0`..`xmm5`, `flags`.
- Stack: 0 bytes.
