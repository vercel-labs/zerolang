# core/memchr_sse2@0.0.0 proof card

Self-verified under `zerolang-simd-v1` (80 bytes). Main SSE2 loop checks `rcx <= len - 16` before 16-byte `movdqu`, with scalar tail bounded by `rcx < len`. Zero stack usage.
