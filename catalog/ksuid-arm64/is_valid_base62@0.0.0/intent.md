# ksuid-arm64/is_valid_base62@0.0.0

Validates a byte buffer as a 27-character ASCII Base62 KSUID string (`len == 27`, every character in `'0'..'9'`, `'A'..'Z'`, or `'a'..'z'`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
