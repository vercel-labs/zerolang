# url-arm64/query_pair_len@0.0.0 proof card

- Code size: 48 bytes (bounded loop <= len iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, len)`, return bound `[0, profile.max_input_bytes]`, and live execution of all 8 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
