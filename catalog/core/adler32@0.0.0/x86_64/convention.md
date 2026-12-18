# core/adler32@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 100 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `buf` (readable pointer, `align: 1`, `span_bytes: rsi`, non-null)
  - `rsi`: `len` (`uint64`, `0 .. profile.max_input_bytes`)
  - `rdx`: `seed` (`uint32` in `edx`, `0 .. 0xffffffff`)
- Returns:
  - `rax`: `adler` (`uint32` `(s2 << 16) | s1`, zero-extended to 64 bits)
- Clobbers: `rax`, `rcx`, `r8`, `r9`, `r10`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`..`r15`, `rdi`, `rsi`, `rdx`, `r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: pure`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rsi`.
