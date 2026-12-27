# net-arm64/ipv6_format_full@0.0.0 proof card

- Code size: 144 bytes (bounded 16-iteration loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-arm64-v1` (dual-decoder cross-check, disjoint read `[0, 16)` / write `[0, 39)` bounds proof, return bound `[0, 39]`, and live execution of all 6 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
