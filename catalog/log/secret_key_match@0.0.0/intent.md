# log/secret_key_match@0.0.0

## x86_64

Case-insensitive structured-log key sensitivity detector for secret redaction: return `1` if `[key, key + len)` contains any of `"key"`, `"pass"`, `"auth"`, `"token"`, `"secret"`, or `"cookie"` as a case-insensitive ASCII substring, else `0`.

- ABI: `rdi = key` (readable, span `rsi`), `rsi = len` -> `rax = is_secret` (`0 | 1`).

## arm64

Same case-insensitive secret key detector.

- ABI: `x0 = key` (readable, span `x1`), `x1 = len` -> `x0 = is_secret` (`0 | 1`).

## wasm32

Same case-insensitive secret key detector.

- ABI: `export "secret_key_match" (key: i32, len: i32) -> i32` (`0 | 1`).
