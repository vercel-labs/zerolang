# ulid-arm64/fmt_str@0.0.0

Formats a 16-byte ULID as a 26-byte uppercase Crockford Base32 ASCII string (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), returning `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
