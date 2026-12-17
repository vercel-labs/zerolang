# arena/reset@0.0.0

Reset an `arena_v1` bump allocator cursor back to its base address.

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `self_verified`
- Code size: 10 bytes
- Side-effect class: `stateful_arena`
- Stack bytes: 0 (alignment: 8)
- Termination: `straight_line`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `arena` | `struct_ptr` | struct `arena_v1`, readwrite, regions=scratch/stack/arena, align=8, nullable=false |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `status` | `int` | u64, range [0, 0] |

## Register Partition

- Clobbers: `rax`, `flags`
- Preserves: `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r11`, `r12`, `r13`, `r14`, `r15`

## Notes

Sets `arena->cursor = arena->base` while keeping `base` and `end` intact, returning `0` in `rax`.
