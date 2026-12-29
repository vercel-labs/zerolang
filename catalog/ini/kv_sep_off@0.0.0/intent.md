# ini/kv_sep_off@0.0.0

## x86_64

Return the 0-based byte offset of the first INI key-value separator (`'='` or `':'`) before NUL/CR/LF in `[line, line + len)` (requiring a non-empty key before the separator), or `-1` if absent or malformed.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = sep_off` (`-1` or `1..len-1`).
- Edge cases: `"host = 127.0.0.1"` -> `5`; `"port: 8080"` -> `4`; `"=val"` -> `-1`; `":val"` -> `-1`; `"no_sep"` -> `-1`; `"a\n=1"` -> `-1`.

## arm64

Return the 0-based byte offset of the first INI key-value separator (`'='` or `':'`) before NUL/CR/LF in `[line, line + len)` (requiring a non-empty key before the separator), or `-1` if absent or malformed.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = sep_off` (`-1` or `1..len-1`).
- Edge cases: `"host = 127.0.0.1"` -> `5`; `"port: 8080"` -> `4`; `"=val"` -> `-1`; `":val"` -> `-1`; `"no_sep"` -> `-1`; `"a\n=1"` -> `-1`.
