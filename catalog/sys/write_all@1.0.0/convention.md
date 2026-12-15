# sys/write_all@1.0.0

Linux x86-64 write-all loop over `write(2)` handling short writes and `-EINTR`.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 52 bytes
- Side-effect class: `syscall:write`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `fd` | `int` | u32, range [0, 2147483647] |
| `rsi` | `buf` | `ptr` | read, regions=buf/rodata/scratch/arena/stack, align=1, nullable=false |
| `rdx` | `count` | `int` | u64, range [0, profile.max_input_bytes] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `bytes_written` | `int` | i64, range [-4095, profile.max_input_bytes], <= rdx |

## Register Partition

- Clobbers: `rax`, `rcx`, `rdx`, `rsi`, `r8`, `r11`, `flags`
- Preserves: `rbx`, `rsp`, `rbp`, `rdi`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`
