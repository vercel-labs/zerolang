# img/write_png_stored@0.0.0 convention

- Target: `linux-x86_64`, ISA profile `zerolang-leaf-v1`, 542 bytes, `rodata: null`.
- Inputs:
  - `rdi`: `rgb8` (readable pointer, `align: 1`, `span_bytes: 3 * width * height`, non-null)
  - `rsi`: `width` (`uint32` in `esi`, `1 .. 16384`)
  - `rdx`: `height` (`uint32` in `edx`, `1 .. 16384`)
  - `rcx`: `out_buf` (writable pointer, `align: 1`, `span_bytes: 63 + height * (6 + 3 * width)`, disjoint from `rdi`, non-null)
- Returns:
  - `rax`: `png_bytes` (`uint64`, exact byte count written)
- Clobbers: `rax`, `r8`, `r9`, `r10`, `r11`, `flags`.
- Preserves: `rbx`, `rbp`, `rsp`, `r12`..`r15`, `rdi`, `rsi`, `rdx`, `rcx`.
- Stack: `stack_bytes: 48`, `stack_align: 8`.
- Memory: `side_effect_class: mem_write`, `disjoint_pairs: [["rdi", "rcx"]]`, `writes_only_declared_params: true`.
- Termination: `nested_bounded_loop`, `max_iterations: 63 + height * (6 + 3 * width)`.
