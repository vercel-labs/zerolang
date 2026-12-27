# str-arm64/ascii_eq_ci@0.0.0

Compares two equal-length byte spans `a[0..len)` and `b[0..len)` ignoring ASCII case (`A..Z` vs `a..z`); returns `1` if equal and `0` otherwise.

- Bounded single loop, 0 stack bytes, 0 callee-saved registers modified.
- Accepts 1-byte aligned byte spans up to `profile.max_input_bytes`.
