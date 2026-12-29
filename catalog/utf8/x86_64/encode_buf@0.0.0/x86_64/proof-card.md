# utf8/encode_buf@0.0.0 proof card

- Code size: 128 bytes (nested bounded loop, 16 stack bytes for saved `rbx`/`rbp`).
- Bundle validation: passes `zero catalog validate`.
- Standalone verifier: passes `zero catalog verify` under `zerolang-leaf-v1` (dual-decoder cross-check, disjoint memory bounds proof over `src[0..src_bytes-1]` and `dst[0..src_bytes-1]`, return bound `[-1, profile.max_copy_bytes]`, and live execution of all public vectors).
- Portable qualification: passes `zero xplat-qualify`.
