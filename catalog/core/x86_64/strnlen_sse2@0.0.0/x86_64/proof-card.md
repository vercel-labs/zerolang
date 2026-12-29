# core/strnlen_sse2@0.0.0 proof card

Self-verified under `zerolang-simd-v1` (66 bytes). Main SSE2 loop checks `rcx <= max_len - 16` before 16-byte `movdqu`, with scalar tail bounded by `rcx < max_len`. Zero stack usage.
