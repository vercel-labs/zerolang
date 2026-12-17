# sys/futex_wait@0.0.0

Linux x86-64 `futex(2)` `FUTEX_WAIT` wrapper (`__NR_futex = 202`, `op = 0`).

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable, edits refused with `immutable-syscall-range`)
- Code size: 18 bytes
- Side-effect class: `syscall:futex`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `uaddr` | `ptr` | read, regions=arena/stack/scratch, span=4, align=4, nullable=false |
| `rsi` | `expected` | `int` | u32, range [0, 4294967295] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `status` | `int` | i64, range [-4095, 0] |

## Register Partition

- Clobbers: `rax`, `rcx`, `rdx`, `rsi`, `r8`, `r10`, `r11`, `flags`
- Preserves: `rbx`, `rsp`, `rbp`, `rdi`, `r9`, `r12`, `r13`, `r14`, `r15`

## Notes

The syscall arguments are `rdi = uaddr`, `rsi = 0` (`FUTEX_WAIT`), `rdx = expected`, `r10 = 0` (NULL timeout), `r8 = 0` (NULL `uaddr2`), and `rax = 202`. The routine clears `rsi`, `r8` and `r10` after it copies `expected` to `edx`, so those three registers plus `rax`, `rcx`, `rdx`, `r11` and the flags are lost. `rdi` is untouched, so the address is still in `rdi` after the wait.
