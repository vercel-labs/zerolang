# sys/fstat@0.0.0

Linux x86-64 `fstat(2)` (`__NR_fstat = 5`) single-syscall wrapper.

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
| `rsi` | `statbuf` | `struct_ptr` | struct `linux_x86_64_stat`, write, regions=scratch/arena/stack, align=8, nullable=false |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `status` | `int` | i64, range [-4095, 0] |

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

Writes a 144-byte Linux x86-64 `struct stat` (`st_size` at offset +48, `st_mode` at offset +24). Classified as `syscall:read` (closest existing class in `zerolang-contract-v1`).
