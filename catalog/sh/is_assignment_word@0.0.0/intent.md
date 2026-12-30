# sh/is_assignment_word@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a POSIX §2.10.2 `ASSIGNMENT_WORD` (`^[A-Za-z_][A-Za-z0-9_]*=.*`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_assign` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` matches `^[A-Za-z_][A-Za-z0-9_]*=`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_assign` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` matches `^[A-Za-z_][A-Za-z0-9_]*=`, else `0`.
