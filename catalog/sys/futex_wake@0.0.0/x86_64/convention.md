# sys/futex_wake@0.0.0

Linux x86-64 `futex(2)` `FUTEX_WAKE` wrapper (`__NR_futex = 202`, `op = 1`) with a zero-count short circuit.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable, edits refused with `immutable-syscall-range`)
- Code size: 28 bytes
- Side-effect class: `syscall:futex`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `uaddr` | `ptr` | read, regions=arena/stack/scratch, span=4, align=4, nullable=false |
| `rsi` | `count` | `int` | u32, range [0, 2147483647] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `woken` | `int` | i64, range [-4095, 2147483647], at most `rsi` when nonnegative |

## Register Partition

- Clobbers: `rax`, `rcx`, `rdx`, `rsi`, `r8`, `r10`, `r11`, `flags`
- Preserves: `rbx`, `rsp`, `rbp`, `rdi`, `r9`, `r12`, `r13`, `r14`, `r15`

## Notes

`count = 0` returns 0 at offset `0x19` without entering the kernel.

Otherwise the syscall arguments are `rdi = uaddr`, `rsi = 1` (`FUTEX_WAKE`), `rdx = count`, `r10 = 0` (NULL timeout), `r8 = 0` (NULL `uaddr2`), and `rax = 202`. The routine copies `count` to `edx` before it overwrites `rsi`, so `count` is a clobber and not a preserved register. A kernel error comes back from the `syscall` at offset `0x16` as a negative value in `rax`, which the routine returns unchanged.
