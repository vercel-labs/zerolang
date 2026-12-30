# font/cff_t2_num_decode

Decode a CFF Type 2 CharString / CFF DICT number token at the start of `(buf, len)`
per Adobe Technical Note #5177 §3.2:
- `32..246`: 1-byte integer `b0 - 139`
- `247..250`: 2-byte positive integer `(b0 - 247) * 256 + b1 + 108`
- `251..254`: 2-byte negative integer `-(b0 - 251) * 256 - b1 - 108`
- `28`: 3-byte big-endian signed `i16`
- `255`: 5-byte big-endian signed 16.16 fixed-point `i32`
Stores the decoded `i32` at `out` and returns bytes consumed (`1, 2, 3, or 5`),
or `-1` without modifying `out` on an operator byte or truncated buffer.
