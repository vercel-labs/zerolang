# x86-64 Convention: utf8/is_boundary@0.0.0

- Inputs: `rdi` = `buf`, `rsi` = `len` (`0..profile.max_input_bytes`), `rdx` = `idx` (`0..profile.max_input_bytes`)
- Output: `rax` = `1` (boundary), `0` (continuation), or `-1` (`idx > len`)
- Clobbers: `rax`, `rcx`, `flags`. Stack: 0 B.
