# pb/tag_field_num@0.0.0

## x86_64

Extract the 29-bit Protocol Buffers field number (`tag >> 3`, `0..536870911`) from a 32-bit field tag.

- ABI: `rdi = tag` (`u32`) -> `rax = field_num` (`0..536870911`).
- Edge cases: `0` -> `0`; `0x08` -> `1`; `0x12` -> `2`; `0xffffffff` -> `536870911`.

## arm64

Extract the 29-bit Protocol Buffers field number (`tag >> 3`, `0..536870911`) from a 32-bit field tag.

- ABI: `x0 = tag` (`u32`) -> `x0 = field_num` (`0..536870911`).
- Edge cases: `0` -> `0`; `0x08` -> `1`; `0x12` -> `2`; `0xffffffff` -> `536870911`.
