# font/sfnt_kind@0.0.0

Classify OpenType / TrueType SFNT table directory signature.

Returns `1` for TrueType (`00 01 00 00`), `2` for OpenType/CFF (`OTTO`), `3` for Apple TrueType (`true`) when `len >= 12`, else `0`.

## wasm32

Classify SFNT header (`1=00 01 00 00, 2="OTTO", 3="true", else 0`).

- ABI: `(buf: i32, len: i32) -> result: i32`.
