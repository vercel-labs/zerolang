# path-arm64/is_unc_root@0.0.0 proof card

- Code size: 160 bytes (two sequential bounded loops <= len total iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, len)`, and live execution of all 13 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
