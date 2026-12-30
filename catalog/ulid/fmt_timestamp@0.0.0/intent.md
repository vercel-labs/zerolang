# ulid/fmt_timestamp@0.0.0

Formats the low 48 bits of a Unix epoch millisecond timestamp `ts_ms` as its 10-byte uppercase Crockford Base32 ULID prefix (`dst[0..10)`), returning `0`.

- Masks `ts_ms` to 48 bits so `dst[0]` is always in `'0'..'7'`.
- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
