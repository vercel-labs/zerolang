# sse_u8@0.0.0

Compute exact Sum of Squared Errors `sum_{i=0..len-1} (a[i] - b[i])^2` across two unsigned byte buffers `[a, a + len)` and `[b, b + len)` for deterministic visual QA (MSE / PSNR). Returns `0` iff identical.
