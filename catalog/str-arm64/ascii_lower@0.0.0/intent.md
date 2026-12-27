# str-arm64/ascii_lower@0.0.0

Copies `len` bytes from `src` to disjoint writable `dst`, converting ASCII uppercase `A..Z` (`0x41..0x5a`) to lowercase `a..z` (`0x61..0x7a`) and leaving all other bytes (including UTF-8 `>= 0x80`) unchanged; returns `len`.

- Bounded single loop, 0 stack bytes, 0 callee-saved registers modified.
- Accepts 1-byte aligned byte spans up to `profile.max_input_bytes`.
