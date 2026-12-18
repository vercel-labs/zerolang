# img/fmt_ppm_header@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 150 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `dst` (writable pointer, `align: 1`, `span_bytes: 32`, non-null)
  - `rsi`: `width` (`uint32` in `esi`, `1 .. 65535`)
  - `rdx`: `height` (`uint32` in `edx`, `1 .. 65535`)
- Returns:
  - `rax`: `written` (`uint64`, `11 .. 21`)
- Clobbers: `rax`, `rcx`, `r8`, `r9`, `r10`, `r11`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`..`r15`, `rdi`, `rsi`, `rdx`.
- Stack: `stack_bytes: 0`, `stack_align: 8`.
- Memory: `side_effect_class: mem_write`, `writes_only_declared_params: true`.
- Termination: `nested_bounded_loop`, `max_iterations: 20`.
