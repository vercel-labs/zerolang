# time-arm64/rfc3339_time_valid@0.0.0 proof card

- Code size: 172 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 8)` guarded by `len == 8`, return range `[0, 1]`, and live execution of all 17 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
