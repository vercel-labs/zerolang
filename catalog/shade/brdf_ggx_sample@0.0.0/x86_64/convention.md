# shade/brdf_ggx_sample@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-simd-v1`, 1307 bytes, no `rodata.bin`.
- Inputs: `rdi` (`hit_mat_v1`, 64 B: `pos, n, f0(w=alpha), albedo`), `rsi` (`ray_v1`, 48 B in/out), `rdx` (`throughput` `vec4f`, 16 B in/out), `xmm0` (`(u1, u2, 0, 0)`).
- Returns: `xmm0` (`pdf`, `f32`, upper lanes zero).
- Clobbers: `rax`, `rcx`, `xmm0`..`xmm15`, `flags`.
- Stack: 112 bytes.
