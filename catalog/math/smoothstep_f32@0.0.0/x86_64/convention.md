# math/smoothstep_f32@0.0.0 — x86_64 convention

- Entry: `xmm0 = edge0 (f32)`, `xmm1 = edge1 (f32)`, `xmm2 = x (f32)`.
- Return: `xmm0 = smoothstep(edge0, edge1, x) (f32)` in `[0, 1]`.
- Profile: `zerolang-simd-v1`, 0 stack bytes, 0 rodata.
