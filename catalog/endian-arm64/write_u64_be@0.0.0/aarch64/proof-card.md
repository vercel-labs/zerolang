# endian-arm64/write_u64_be@0.0.0 proof card

- Code size: 16 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-func-arm64-v2` (dual-decoder cross-check, memory bounds proof over `dst[0..7]`, and live execution of all 8 canary-guarded public vectors).
- Portable qualification: passes `zero xplat-qualify`.
