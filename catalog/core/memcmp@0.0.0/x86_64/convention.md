# core/memcmp@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 60 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `a` (readable pointer, `align: 1`, `span_bytes: rdx`, non-null)
  - `rsi`: `b` (readable pointer, `align: 1`, `span_bytes: rdx`, non-null)
  - `rdx`: `len` (`uint64`, `0 .. profile.max_input_bytes`)
- Returns:
  - `rax`: `diff` (`int64`, `-255 .. 255`, exact `a[i] - b[i]` at first mismatch or `0`)
- Clobbers: `rax`, `rcx`, `r8`, `r9`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`–`r15`, `rdi`, `rsi`, `rdx`, `r10`, `r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: pure`, `disjoint_pairs: []`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rdx`.
