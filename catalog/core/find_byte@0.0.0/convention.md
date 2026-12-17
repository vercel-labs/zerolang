# core/find_byte@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 21 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `buf` (readable pointer, `align: 1`, `span_bytes: rsi`, non-null)
  - `rsi`: `len` (`uint64`, `0 .. profile.max_input_bytes`)
  - `rdx`: `needle` (`uint8`, `0 .. 255`)
- Returns:
  - `rax`: `index` (`uint64`, `0 .. len`; `< len` if found, `== len` if absent; `max_param: rsi`)
- Clobbers: `rax`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`–`r15`, `rcx`, `rdx`, `rdi`, `rsi`, `r8`–`r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: pure`, `disjoint_pairs: []`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rsi`.
