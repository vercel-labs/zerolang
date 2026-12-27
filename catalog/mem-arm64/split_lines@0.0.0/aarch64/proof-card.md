# mem-arm64/split_lines@0.0.0 proof card

- Code size: 116 bytes (bounded loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint memory bounds proof over `buf[0..len-1]` and `out_spans[0..len*8-1]`, return bound `[0, profile.max_copy_bytes]`, and live execution of all public vectors).
- Portable qualification: passes `zero xplat-qualify`.
