# sys/getdents64@1.0.0

Linux x86-64 `getdents64(2)` (`__NR_getdents64 = 217`) single-syscall wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 8 bytes
- Side-effect class: `syscall:read`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `fd` | `int` | u32, range [0, 2147483647] |
| `rsi` | `dirp` | `ptr` | write, regions=scratch/arena/stack, align=8, nullable=false |
| `rdx` | `count` | `int` | u64, range [0, profile.max_input_bytes] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `bytes_read` | `int` | i64, range [-4095, profile.max_input_bytes], <= rdx |

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

`dirp` requires 8-byte alignment for `struct linux_dirent64`. Classified as `syscall:read` (closest existing class in `zerolang-contract-v1`).
