# math/log_f32@0.0.0 — x86_64 convention

- Entry: `xmm0 = x (f32)`.
- Return: `xmm0 = ln(max(x, 2^-126)) (f32)`.
- Profile: `zerolang-simd-v1`, 0 stack bytes, 0 rodata.
