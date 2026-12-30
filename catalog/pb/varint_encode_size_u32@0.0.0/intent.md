# pb/varint_encode_size_u32@0.0.0

Return the exact Protocol Buffers base-128 varint encoded byte count (`1..5`) for an unsigned 32-bit integer `v` (`0..4294967295`):
- `< 2^7` -> `1`
- `< 2^14` -> `2`
- `< 2^21` -> `3`
- `< 2^28` -> `4`
- `>= 2^28` -> `5`

Pure leaf, 0 stack bytes.
