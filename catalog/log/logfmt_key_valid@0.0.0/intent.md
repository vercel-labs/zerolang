# log/logfmt_key_valid@0.0.0

## x86_64

Return `1` if `[key, key + len)` is a valid non-empty `logfmt` key (every byte printable ASCII `0x21..0x7E` excluding `'='` and `'"'`), else `0`.

- ABI: `rdi = key` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"level"` -> `1`; `"http.status_code"` -> `1`; `"a=b"` -> `0`; `"a\"b"` -> `0`; `"a b"` -> `0`; `"a\tb"` -> `0`.

## arm64

Return `1` if `[key, key + len)` is a valid non-empty `logfmt` key (every byte printable ASCII `0x21..0x7E` excluding `'='` and `'"'`), else `0`.

- ABI: `x0 = key` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"level"` -> `1`; `"http.status_code"` -> `1`; `"a=b"` -> `0`; `"a\"b"` -> `0`; `"a b"` -> `0`; `"a\tb"` -> `0`.
