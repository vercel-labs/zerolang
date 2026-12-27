# endian-arm64/read_u16_le@0.0.0 proof card

- Code size: 12 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 2)`, and live execution of all 8 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
