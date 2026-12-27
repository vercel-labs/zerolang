# url-arm64/percent_decode@0.0.0 proof card

- Code size: 172 bytes (bounded loop <= len iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint read/write bounds proof over `[0, len)`, return bound `[-1, profile.max_input_bytes]`, and live canary-guarded execution of all 10 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
