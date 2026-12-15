# arena/init@1.0.0

Initialize a 24-byte `arena_v1` bump allocator header from a backing memory region (such as `sys/mmap`).

## Metadata

- Target: `linux-x86_64`
- ISA profile: `zerolang-catalog-v1`
- Verification mode: `self_verified`
- Code size: 57 bytes
- Side-effect class: `stateful_arena`
- Stack bytes: 0 (alignment: 8)
- Termination: `straight_line`

## Parameters

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rdi` | `arena` | `struct_ptr` | struct `arena_v1`, write, regions=scratch/stack/arena, align=8, nullable=false |
| `rsi` | `base` | `ptr` | readwrite, regions=arena/scratch, align=1, nullable=true |
| `rdx` | `capacity` | `int` | u64, range [0, profile.max_tracked] |

## Returns

| Register | Name | Kind | Details |
| --- | --- | --- | --- |
| `rax` | `status` | `int` | i64, range [-22, 0] |

## Register Partition

- Clobbers: `rax`, `flags`
- Preserves: `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r11`, `r12`, `r13`, `r14`, `r15`

## Notes

Struct `arena_v1` layout (24 bytes, 8-byte aligned): `+0: u64 base`, `+8: u64 cursor`, `+16: u64 end`. Rejects NULL `base`, Linux negative-errno `mmap` returns (`[-4095, -1]`), and 64-bit `base + capacity` wraparound by zeroing the header and returning `-22` (`-EINVAL`).
