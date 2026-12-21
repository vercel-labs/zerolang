# core/memcpy@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 54 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `dst` (writable pointer, `align: 1`, `span_bytes: rdx`, non-null)
  - `rsi`: `src` (readable pointer, `align: 1`, `span_bytes: rdx`, non-null)
  - `rdx`: `len` (`uint64`, `0 .. profile.max_copy_bytes`)
- Returns:
  - `rax`: `dst_out` (`ptr_alias` of `rdi`)
- Clobbers: `rax`, `rcx`, `r8`, `r9`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`–`r15`, `rdi`, `rsi`, `rdx`, `r10`, `r11`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: mem_write`, `disjoint_pairs: [["rdi", "rsi"]]`, `writes_only_declared_params: true`.
- Termination: `bounded_loop`, `max_iterations: rdx`.
