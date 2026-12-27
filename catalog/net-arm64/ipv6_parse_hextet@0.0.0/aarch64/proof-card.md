# net-arm64/ipv6_parse_hextet@0.0.0 proof card

- Code size: 112 bytes (bounded loop <= 5 iterations, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, memory bounds proof over `[0, len)`, return bound `[-1, 327679]`, and live execution of all 12 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
