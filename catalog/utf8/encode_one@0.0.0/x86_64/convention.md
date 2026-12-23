# x86-64 Convention: utf8/encode_one@0.0.0

- Inputs: `rdi` = writable `dst` (at least 4 bytes), `esi` = `cp` (`u32`)
- Output: `rax` = `1..4` bytes written, or `-1` on invalid scalar value (`dst` unchanged on error)
- Clobbers: `rax`, `flags`. Stack: 0 B.
