# pb/tag_wire_type@0.0.0

## x86_64

Extract the 3-bit Protocol Buffers wire type (`tag & 7`, `0..7`) from a 32-bit field tag.

- ABI: `rdi = tag` (`u32`) -> `rax = wire_type` (`0..7`).
- Edge cases: `0x08` (field 1 varint) -> `0`; `0x12` (field 2 LEN) -> `2`; `0x0d` (field 1 I32) -> `5`; `0xffffffff` -> `7`.

## arm64

Extract the 3-bit Protocol Buffers wire type (`tag & 7`, `0..7`) from a 32-bit field tag.

- ABI: `x0 = tag` (`u32`) -> `x0 = wire_type` (`0..7`).
- Edge cases: `0x08` (field 1 varint) -> `0`; `0x12` (field 2 LEN) -> `2`; `0x0d` (field 1 I32) -> `5`; `0xffffffff` -> `7`.
