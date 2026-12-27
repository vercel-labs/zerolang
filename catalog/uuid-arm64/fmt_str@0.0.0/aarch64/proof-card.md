# uuid-arm64/fmt_str@0.0.0 proof card

- Code size: 140 bytes (bounded 32-iteration loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `src[0, 16)` and `dst[0, 36)`, disjointness enforcement, and live execution of all 5 canary-guarded public vectors).
- Portable qualification: passes `zero xplat-qualify`.
