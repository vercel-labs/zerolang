# x86-64 Convention: cli/exit_status_from_err@0.0.0

- Input: `edi` = 32-bit two's-complement `status` (`u32`, `0..0xFFFFFFFF`)
- Output: `rax` = POSIX exit code (`0..255`)
- Clobbers: `rax`, `rcx`, `flags`. Stack: 0 B.
