# ulid/timestamp_from_str@0.0.0

Decodes the 48-bit Unix epoch millisecond timestamp directly from the first 10 characters `src[0..10)` of a case-insensitive Crockford Base32 ULID string (`src[0]` in `'0'..'7'`, rejecting `I`/`L`/`O`/`U`), returning the timestamp (`0..2^48-1`) or `-1` on invalid input.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
