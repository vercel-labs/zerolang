# core/memcmp_sse2@0.0.0 proof card

Self-verified under `zerolang-simd-v1` (79 bytes). Main SSE2 loop checks `rcx <= len - 16` before two 16-byte `movdqu` loads, with scalar tail returning exact `a[i] - b[i]`. Zero stack usage.
