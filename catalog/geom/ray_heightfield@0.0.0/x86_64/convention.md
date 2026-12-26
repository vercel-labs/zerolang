# geom/ray_heightfield@0.0.0 — x86_64 convention

- Entry: `rdi = hf_hdr[64]`, `rsi = heights[r9]`, `rdx = ray[48]`, `rcx = hit_out[32]`, `r8d = max_steps (0..65536)`, `r9d = height_bytes (0..67108864)`, `xmm0 = tmax`.
- Return: `eax = 1` on hit (writing `hit_out`), `0` on miss.
- Profile: `zerolang-simd-v1`, 80 stack bytes, 0 rodata.
