# geom/ray_tri@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 312 bytes, no `rodata.bin`.
- Inputs: `rdi` (`ray_v1`: 48 bytes aligned 16, `origin`, `dir`, `inv_dir` as `vec4f`), `rsi` (`tri_edge_v1`: 48 bytes aligned 16, `v0`, `e1 = v1 - v0`, `e2 = v2 - v0` as `vec4f`), `xmm0` (`tmax` as `f32`).
- Returns: `eax` (`hit`: `1` on intersection, `0` on miss), `xmm0` (`(t, u, v, 0)` on hit, `(0, 0, 0, 0)` on miss).
- Clobbers: `rax`, `xmm0`..`xmm10`, `flags`.
- Stack: 0 bytes.
