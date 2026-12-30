# resp/is_resp3_null@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with the 3-byte Redis RESP3 null frame `"_\r\n"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_null` (`0 | 1`).

## arm64

Return `1` if `[buf, buf + len)` starts with `"_\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_null` (`0 | 1`).

## wasm32

Return `1` if `[buf, buf + len)` starts with `"_\r\n"`, else `0`.
