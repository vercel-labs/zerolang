# tar/pax_record_next@0.0.0

Validate and measure one POSIX.1-2001 PAX extended header record (`"<len> <key>=<value>\n"`) at `[buf, buf + len)`. Rejects empty/short input (`< 5`), leading `'0'` in length, non-decimal digits, length exceeding `len`, empty key, `'\n'` inside key, missing `'='`, or missing trailing `'\n'` at `buf[rec_len - 1]`. Returns `rec_len` (`5..len`) on success, or `-1` if malformed or truncated.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = rec_len` (`-1` or `5..len`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = rec_len` (`-1` or `5..len`).
- ABI (wasm32): `(buf: i32, len: i32) -> i32` (`-1` or `5..len`).
