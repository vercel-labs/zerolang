# shade/fbm_ridged_2d@0.0.0 — x86_64 convention

- Entry: `xmm0 = (x, y, lacunarity, gain)`, `xmm1 = (ridge_mix [0..1], erosion_k [>=0], 0, 0)`, `edi = octaves (1..8)`, `esi = seed (u32)`.
- Return: `xmm0 = (height, dh/dx, dh/dy, ridge_acc)`.
- Profile: `zerolang-simd-v1`, 80 stack bytes, 0 rodata.
