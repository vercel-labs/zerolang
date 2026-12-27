# log-arm64/logfmt_key_valid@0.0.0 proof card

- Code size: 72 bytes (bounded scan <= len iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof, and live execution of all 9 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
