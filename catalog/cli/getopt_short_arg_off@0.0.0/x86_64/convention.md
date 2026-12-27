# cli/getopt_short_arg_off x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len`, `rdx = flag` (`0..255`) -> `rax = arg_off` (`-1`, `0`, or `2..len-1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
