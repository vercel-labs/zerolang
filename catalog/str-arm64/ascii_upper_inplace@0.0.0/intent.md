# str-arm64/ascii_upper_inplace@0.0.0

Converts ASCII lowercase `a..z` (`0x61..0x7a`) to uppercase `A..Z` (`0x41..0x5a`) in-place inside `buf[0..len)`, leaving all other bytes (including UTF-8 `>= 0x80`) unchanged; returns `len`.

- Bounded single loop, 0 stack bytes, 0 callee-saved registers modified.
- Accepts 1-byte aligned byte spans up to `profile.max_input_bytes`.
