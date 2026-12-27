# str-arm64/ascii_trim_right

Return the trimmed length of `[buf, buf + len)` after removing trailing ASCII whitespace (`' '` `0x20` and `0x09..0x0D`).

- ABI: `x0 = buf`, `x1 = len` -> `x0 = trimmed_len (0..len)`.
