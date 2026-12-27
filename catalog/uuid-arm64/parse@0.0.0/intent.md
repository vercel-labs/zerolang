# uuid-arm64/parse@0.0.0

Parses a 36-byte case-insensitive hyphenated RFC 9562 UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) into a 16-byte writable buffer, returning `0` on success and `1` on invalid syntax.

- Bounded 32-iteration nibble loop, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment and requires disjoint `src` and `dst` buffers.
