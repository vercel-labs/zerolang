# codec-arm64/hex_encode_upper@0.0.0 proof card

- Code size: 84 bytes (bounded loop <= len iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint read `[0, len)` and write `[0, 2*len)` bounds proof, return bound `[0, 4096]`, and live canary-guarded execution of all 8 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
