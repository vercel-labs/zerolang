# time-arm64/iso8601_parse_time@0.0.0 proof card

- Code size: 188 bytes (straight-line, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, 8)` guarded by `len == 8`, and live execution of all 14 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
