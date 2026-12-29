# str-arm64/split_byte@0.0.0

Scans `buf[0..len)` for the first occurrence of delimiter byte `delim` (`0..255`) and returns the prefix length before it (`0..len`, returning `len` when `delim` is absent).

- Bounded single loop, 0 stack bytes, 0 callee-saved registers modified.
- Accepts 1-byte aligned byte spans up to `profile.max_input_bytes`.
