# uuid-arm64/fmt_str@0.0.0

Formats a 16-byte RFC 9562 UUID buffer into a 36-byte canonical lowercase hyphenated ASCII string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).

- Bounded 32-iteration nibble loop, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment and requires disjoint `src` and `dst` buffers.
