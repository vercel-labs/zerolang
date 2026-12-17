# sys/munmap@0.0.0

Linux x86-64 `munmap(2)` (`__NR_munmap = 11`) single-syscall wrapper.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `audited_syscall_primitive` (unforkable; edits refused with `immutable-syscall-range`)
- Code size: 8 bytes
- Side-effect class: `syscall:mmap_rw`
- Stack bytes: 0 (alignment: 8)
- Termination: `os_blocking`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `addr` | `ptr` | readwrite, regions=arena, align=64, nullable=false |
| `rsi` | `length` | `int` | u64, range [1, profile.max_tracked] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `status` | `int` | i64, range [-4095, 0] |

## Register Partition

- Clobbers: `rax`, `rcx`, `r11`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r12`, `r13`, `r14`, `r15`

## Notes

Kernel requires 4096-byte page alignment on `addr` (`zerolang-contract-v1` max `align` is 64). Classified as `syscall:mmap_rw` (no separate `syscall:munmap` in `SIDE_EFFECT_CLASSES` yet).
