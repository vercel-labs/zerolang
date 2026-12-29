# regex/char_class_end@0.0.0

## x86_64

Starting at `buf[0] == '['`, scan a POSIX/PCRE bracket expression `[...]` (treating leading `]` or `^]` as literal, handling `\` escapes, and skipping inner POSIX `[:...:]`, `[=...=]`, and `[. ... .]` expressions) and return the byte offset of the closing `']'`, or `-1` if invalid/unclosed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = close_off` (`-1` or `2..len-1`).
- Edge cases: `"[a-z]+"` -> `4`; `"[]a]"` -> `3`; `"[^]a]"` -> `4`; `"[[:alpha:]]"` -> `10`; `"[[=a=]]"` -> `6`; `"[[.ch.]]"` -> `7`; `"[a\\]b]"` -> `5`; `"[]"`, `"[^]"`, `"[[:alpha:]"` -> `-1`.

## arm64

Starting at `buf[0] == '['`, scan a POSIX/PCRE bracket expression `[...]` (treating leading `]` or `^]` as literal, handling `\` escapes, and skipping inner POSIX `[:...:]`, `[=...=]`, and `[. ... .]` expressions) and return the byte offset of the closing `']'`, or `-1` if invalid/unclosed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or `2..len-1`).
- Edge cases: `"[a-z]+"` -> `4`; `"[]a]"` -> `3`; `"[^]a]"` -> `4`; `"[[:alpha:]]"` -> `10`; `"[[=a=]]"` -> `6`; `"[[.ch.]]"` -> `7`; `"[a\\]b]"` -> `5`; `"[]"`, `"[^]"`, `"[[:alpha:]"` -> `-1`.
