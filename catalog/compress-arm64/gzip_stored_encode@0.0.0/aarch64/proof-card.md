# compress-arm64/gzip_stored_encode@0.0.0 proof card

- Code size: 280 bytes (nested bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-func-arm64-v2` (dual-decoder cross-check, disjoint memory bounds proof over `src[0..src_len-1]` and `dst[0..src_len+22]`, return bound `[23, 4096]`, and live execution of all RFC 1952 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
