# arena/alloc@1.0.0

Aligned bump allocation from an initialized `arena_v1` descriptor.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `self_verified`
- Code size: 56 bytes
- Side-effect class: `stateful_arena`
- Stack bytes: 0 (alignment: 8)
- Termination: `straight_line`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `arena` | `struct_ptr` | struct `arena_v1`, readwrite, regions=scratch/stack/arena, align=8, nullable=false |
| `rsi` | `size` | `int` | u64, range [0, profile.max_tracked] |
| `rdx` | `align` | `int` | u64, range [1, profile.max_tracked] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `ptr` | `ptr` | region=arena, nullable=true |

## Register Partition

- Clobbers: `rax`, `rcx`, `r8`, `flags`
- Preserves: `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r9`, `r10`, `r11`, `r12`, `r13`, `r14`, `r15`

## Notes

Validates `align` is a nonzero power of two, rounds `cursor` up to `align` with carry check, checks `aligned + size` for carry and `<= end`, commits `cursor = aligned + size`, and returns `aligned` (or `0` / NULL without mutating `cursor` on any failure).
