# http/token_len@0.0.0

## x86_64

Scan `[buf, buf + len)` and return the length of the longest leading run of RFC 9110 §5.6.2 HTTP `tchar` token characters.

- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
- Returns `0..len` in `rax`.

## arm64

Scan `[buf, buf + len)` and return the length of the longest leading run of RFC 9110 §5.6.2 HTTP `tchar` token characters.

- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
- Returns `0..len` in `x0`.
