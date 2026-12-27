# codec-arm64/b32_is_valid@0.0.0

Validate whether `[buf, buf + len)` is a strict RFC 4648 §6 padded Base32 string (`len % 8 == 0`, symbols in `'A'..'Z'` or `'2'..'7'`, and trailing `'='` padding count in `{0, 1, 3, 4, 6}` with no data symbols after `'='`).

- Returns `1` if valid (including empty input), `0` otherwise.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
