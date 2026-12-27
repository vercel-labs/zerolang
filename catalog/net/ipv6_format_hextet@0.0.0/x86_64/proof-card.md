# net/ipv6_format_hextet@0.0.0 proof card

- Code size: 77 bytes (bounded 4-iteration loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-v1` (dual-decoder cross-check, writable span bounds proof over `[0, 4)`, return bound `[0, 4]`, and live canary-guarded execution of all 10 public vectors).
- Portable qualification: passes `zero xplat-qualify`.
