# sys/openat@1.0.0

Linux x86-64 `openat(2)` (`__NR_openat = 257`) single-syscall wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 11 bytes
- Side-effect class: `syscall:write`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `dirfd` | `int` | i32, range [-100, 2147483647] |
| `rsi` | `pathname` | `ptr` | read, regions=buf/rodata/scratch/arena/stack, align=1, nullable=false |
| `rdx` | `flags` | `int` | u32, range [0, 2147483647] |
| `rcx` | `mode` | `int` | u32, range [0, 4095] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `fd` | `int` | i64, range [-4095, 2147483647] |

## Register Partition

- Clobbers: `rax`, `rcx`, `r10`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r12`, `r13`, `r14`, `r15`

## Notes

Translates System V 4th argument `rcx` into Linux syscall register `r10`. Classified as `syscall:write` (closest existing class in `zerolang-contract-v1`).
