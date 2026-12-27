# shade/noise_grad_2d@0.0.0 — x86_64 convention

- Entry: `xmm0 = p (vec4f: lane0=x, lane1=y)`, `edi = seed (u32)`.
- Return: `xmm0 = (val, dval/dx, dval/dy, 0.0)`.
- Profile: `zerolang-simd-v1`, 0 stack bytes, 0 rodata.
