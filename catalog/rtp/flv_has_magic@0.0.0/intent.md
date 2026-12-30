# rtp/flv_has_magic@0.0.0

Detect Adobe FLV v1 container 9-byte header magic.

Checks whether `buf[0..len)` is at least 9 bytes and begins with ASCII `FLV` followed by version byte `0x01` (`46 4c 56 01`).

## wasm32

Return `1` if `len >= 9` and `buf[0..4] == 46 4c 56 01`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
