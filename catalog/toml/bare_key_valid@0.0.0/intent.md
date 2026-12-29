# toml/bare_key_valid@0.0.0

## x86_64

Return `1` if `[key, key + len)` is a valid TOML v1.0.0 unquoted bare key (`len >= 1` and every byte in `[A-Za-z0-9_-]`), else `0`.

- ABI: `rdi = key` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"key"` -> `1`; `"bare_key"` -> `1`; `"bare-key"` -> `1`; `"1234"` -> `1`; `"-"` -> `1`; `"a.b"` -> `0`; `"a b"` -> `0`.

## arm64

Return `1` if `[key, key + len)` is a valid TOML v1.0.0 unquoted bare key (`len >= 1` and every byte in `[A-Za-z0-9_-]`), else `0`.

- ABI: `x0 = key` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"key"` -> `1`; `"bare_key"` -> `1`; `"bare-key"` -> `1`; `"1234"` -> `1`; `"-"` -> `1`; `"a.b"` -> `0`; `"a b"` -> `0`.
