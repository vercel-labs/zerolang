# core/span_eq@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 68 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `a_ptr` (readable pointer, `align: 1`, `span_bytes: rsi`, non-null)
  - `rsi`: `a_len` (`uint64`, `0 .. profile.max_input_bytes`)
  - `rdx`: `b_ptr` (readable pointer, `align: 1`, `span_bytes: rcx`, non-null)
  - `rcx`: `b_len` (`uint64`, `0 .. profile.max_input_bytes`)
- Returns:
  - `rax`: `equal` (`uint64`, `0` or `1`)
- Clobbers: `rax`, `r8`, `r9`, `r10`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`–`r15`, `rdi`, `rsi`, `rdx`, `rcx`, `r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: pure`, `disjoint_pairs: []`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rsi`.
