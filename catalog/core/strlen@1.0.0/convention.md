# core/strlen@1.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 22 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `buf` (readable pointer, `align: 1`, `span_bytes: rsi`, non-null)
  - `rsi`: `max_len` (`uint64`, `0 .. profile.max_input_bytes`)
- Returns:
  - `rax`: `len` (`uint64`, `0 .. profile.max_input_bytes`, `max_param: rsi`)
- Clobbers: `rax`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`–`r15`, `rcx`, `rdx`, `rdi`, `rsi`, `r8`–`r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: pure`, `disjoint_pairs: []`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rsi`.
