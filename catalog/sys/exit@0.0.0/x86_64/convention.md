# sys/exit@0.0.0

Linux x86-64 `exit_group(2)` (`__NR_exit_group = 231`) process-termination wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 9 bytes
- Side-effect class: `syscall:exit`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `status` | `int` | u32, range [0, 255] |

## Returns

Does not return.

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

Uses `__NR_exit_group` (231) rather than `__NR_exit` (60) to terminate the entire process cleanly and match the sandboxed runner's seccomp allowlist. The trailing `jmp 0000` prevents fallthrough if the kernel were ever to return.
