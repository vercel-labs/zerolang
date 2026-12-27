# mem-arm64/count_lines@0.0.0 proof card

- Code size: 68 bytes (bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `buf[0..len-1]`, and live execution of all public vectors).
- Portable qualification: passes `zero xplat-qualify`.
