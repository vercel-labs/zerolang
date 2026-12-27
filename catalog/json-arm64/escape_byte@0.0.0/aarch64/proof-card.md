# json-arm64/escape_byte@0.0.0 proof card

- Code size: 212 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, writable span bounds proof over `[0, 6)`, return bound `[1, 6]`, and live canary-guarded execution of all 14 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
