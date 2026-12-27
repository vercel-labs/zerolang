# net-arm64/ipv6_parse_full@0.0.0 proof card

- Code size: 168 bytes (bounded 32-iteration loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint read `[0, len)` / write `[0, 16)` bounds proof, return bound `[-1, 16]`, and live execution of all 10 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
