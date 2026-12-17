# sys/mmap@0.0.0

Linux x86-64 `mmap(2)` (`__NR_mmap = 9`) single-syscall wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 11 bytes
- Side-effect class: `syscall:mmap_rw`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `addr` | `int` | u64, range [0, profile.max_tracked] |
| `rsi` | `length` | `int` | u64, range [1, profile.max_tracked] |
| `rdx` | `prot` | `int` | u32, range [0, 3] |
| `rcx` | `flags` | `int` | u32, range [0, 2147483647] |
| `r8` | `fd` | `int` | i32, range [-1, 2147483647] |
| `r9` | `offset` | `int` | u64, range [0, profile.max_tracked] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `mapped_addr` | `int` | i64, range [-4095, profile.max_tracked] |

## Register Partition

- Clobbers: `rax`, `rcx`, `r10`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r12`, `r13`, `r14`, `r15`

## Notes

Contract caps `prot` at `3` (`PROT_READ | PROT_WRITE`, enforcing W^X by denying `PROT_EXEC = 4`). Raw Linux `mmap(2)` returns a page-aligned canonical user address on success or `-errno` in `[-4095, -1]` on failure.
