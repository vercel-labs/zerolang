# uuid-arm64/version@0.0.0 proof card

- Code size: 16 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 16)`, clamped return range `[0, 15]`, and live execution of all 10 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
