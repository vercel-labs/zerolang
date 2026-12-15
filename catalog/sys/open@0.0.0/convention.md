# sys/open@0.0.0

Linux x86-64 `open(2)` (`__NR_open = 2`) single-syscall wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 8 bytes
- Side-effect class: `syscall:write`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `pathname` | `ptr` | read, regions=buf/rodata/scratch/arena/stack, align=1, nullable=false |
| `rsi` | `flags` | `int` | u32, range [0, 2147483647] |
| `rdx` | `mode` | `int` | u32, range [0, 4095] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `fd` | `int` | i64, range [-4095, 2147483647] |

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

PR #454 `SIDE_EFFECT_CLASSES` has no `syscall:open` entry; classified conservatively as `syscall:write` because `O_CREAT`/`O_TRUNC` can mutate the filesystem. `pathname` is a NUL-terminated C string (`span_bytes` lower-bounded at 1 because `zerolang-contract-v1` has no `cstr` span kind yet).
