# compress-arm64/zlib_stored_encode@0.0.0 proof card

- Code size: 176 bytes (bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-func-arm64-v2` (dual-decoder cross-check, disjoint memory bounds proof over `src[0..src_len-1]` and `dst[0..src_len+10]`, return bound `[11, 4096]`, and live execution of all RFC 1950 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
