# ssh/str_total_len@0.0.0

## x86_64

Read an RFC 4251 §5 4-byte big-endian SSH `string` length prefix `slen` from `[buf, buf + len)` (`len >= 4`, `slen <= 0x7fffffff`) and return total wire byte length `slen + 4` (`4..2147483651`), or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `4..2147483651`).
- Edge cases: `<4` bytes -> `-1`; empty string `00000000` -> `4`; `"ssh-rsa"` (`len=7`) -> `11`; max `0x7fffffff` -> `2147483651`; bit-31 set `0x80000000` -> `-1`.

## arm64

Read an RFC 4251 §5 4-byte big-endian SSH `string` length prefix `slen` from `[buf, buf + len)` (`len >= 4`, `slen <= 0x7fffffff`) and return total wire byte length `slen + 4` (`4..2147483651`), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `4..2147483651`).
- Edge cases: `<4` bytes -> `-1`; empty string `00000000` -> `4`; `"ssh-rsa"` (`len=7`) -> `11`; max `0x7fffffff` -> `2147483651`; bit-31 set `0x80000000` -> `-1`.
