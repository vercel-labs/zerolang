# pb/tag_make@0.0.0

## x86_64

Encode a Protocol Buffers field tag `(field_num << 3) | wire_type` from `field_num` (`1..536870911`) and `wire_type` (`0..5`).

- ABI: `rdi = field_num`, `rsi = wire_type` -> `rax = tag` (`u32`).
- Edge cases: `(1, 0) -> 0x08`; `(2, 2) -> 0x12`; `(536870911, 5) -> 0xfffffffd`.

## arm64

Encode a Protocol Buffers field tag `(field_num << 3) | wire_type` from `field_num` (`1..536870911`) and `wire_type` (`0..5`).

- ABI: `x0 = field_num`, `x1 = wire_type` -> `x0 = tag` (`u32`).
- Edge cases: `(1, 0) -> 0x08`; `(2, 2) -> 0x12`; `(536870911, 5) -> 0xfffffffd`.
