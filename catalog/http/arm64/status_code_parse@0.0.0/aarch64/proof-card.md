# http-arm64/status_code_parse@0.0.0 proof card

- Code size: 96 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 3)` guarded by `len >= 3`, return bound `[-1, 599]`, and live execution of all 12 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
