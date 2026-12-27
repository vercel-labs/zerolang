# uuid-arm64/parse@0.0.0 proof card

- Code size: 196 bytes (bounded 32-iteration loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `src[0, 36)` and `dst[0, 16)`, disjointness enforcement, return range `[0, 1]`, and live execution of all 10 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
