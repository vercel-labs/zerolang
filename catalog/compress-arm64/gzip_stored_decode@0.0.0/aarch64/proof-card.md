# compress-arm64/gzip_stored_decode@0.0.0 proof card

- Code size: 380 bytes (nested bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-func-arm64-v2` (dual-decoder cross-check, disjoint memory bounds proof over `src[0..src_len-1]` and `dst[0..src_len-1]`, return bound `[-1, profile.max_copy_bytes]`, and live execution of all positive and corrupted-stream RFC 1952 vectors).
- Portable qualification: passes `zero xplat-qualify`.
