# core/memcmp_sse2@0.0.0

Verified 16-byte SSE2 `memcmp` comparing `a[0..len)` and `b[0..len)`. Returns `0` when equal or signed byte difference `a[i] - b[i]` in `[-255, 255]`.
