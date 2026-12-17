# geom/ray_aabb@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 120 bytes, no `rodata.bin`.
- Inputs: `rdi` (`ray_v1`: 48 bytes aligned 16, `origin`, `dir`, `inv_dir` as `vec4f`), `rsi` (`aabb_v1`: 32 bytes aligned 16, `bmin`, `bmax` as `vec4f`), `xmm0` (`tmax` as `f32`).
- Returns: `eax` (`hit`: `1` on intersection, `0` on miss), `xmm0` (`tmin` in lane 0, upper lanes zero).
- Clobbers: `rax`, `xmm0`..`xmm7`, `flags`.
- Stack: 0 bytes.
