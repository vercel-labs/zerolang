# sys/getcwd@0.0.0

Linux x86-64 `getcwd(2)` (`__NR_getcwd = 79`) single-syscall wrapper.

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
| `rdi` | `buf` | `ptr` | write, regions=scratch/arena/stack, align=1, nullable=false |
| `rsi` | `size` | `int` | u64, range [0, profile.max_input_bytes] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `len_with_nul` | `int` | i64, range [-4095, profile.max_input_bytes], <= rsi |

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

Linux raw `getcwd(2)` returns the length written including the NUL terminator (`>= 2`), or negative errno (`-34` `ERANGE` if `size` is too small). Classified as `syscall:read` (closest existing class in `zerolang-contract-v1`).
