# pb/tag_encode_size@0.0.0

Return the exact encoded varint tag byte size (`1..5`) for a valid Protocol Buffers field number `field_num` (`1..536870911`, excluding reserved `19000..19999`), or `0` if invalid:
- `1..15` -> `1`
- `16..2047` -> `2`
- `2048..18999`, `20000..262143` -> `3`
- `262144..33554431` -> `4`
- `33554432..536870911` -> `5`
- `0`, `19000..19999`, `> 536870911` -> `0`

Pure leaf, 0 stack bytes.
