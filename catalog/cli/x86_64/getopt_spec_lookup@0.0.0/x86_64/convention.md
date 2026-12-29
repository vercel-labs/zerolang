# cli/getopt_spec_lookup x86-64 convention

- ABI: `rdi = optstr` (readable, span `rsi`), `rsi = len`, `rdx = flag` (`0..255`) -> `rax = arg_kind` (`-1..2`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
