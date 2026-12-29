# mem-arm64/xor_copy@0.0.0 proof card

- Code size: 44 bytes (bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint memory bounds proof over `dst[0..len-1]` and `src[0..len-1]`, return bound `[0, profile.max_copy_bytes]`, and live execution of all canary-guarded public vectors).
- Portable qualification: passes `zero xplat-qualify`.
