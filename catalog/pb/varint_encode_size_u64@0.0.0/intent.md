# pb/varint_encode_size_u64@0.0.0

Return the exact Protocol Buffers base-128 varint encoded byte count (`1..10`) for any unsigned 64-bit integer `v` (`0..2^64 - 1`), computed branchlessly as `1 + sum_{k=1..9} ((v >> (7*k)) != 0)`.

Pure leaf, 0 stack bytes.
