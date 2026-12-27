# uuid-arm64/set_v4_bits@0.0.0 proof card

- Code size: 40 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 16)`, writable-region enforcement, and live execution of all 7 canary-guarded public vectors).
- Portable qualification: passes `zero xplat-qualify`.
