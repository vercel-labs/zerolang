# jwt/decoded_len@0.0.0

## x86_64

Compute the exact decoded byte length of an unpadded RFC 4648 §5 Base64URL string of length `b64url_len` (`0..max_input_bytes`), returning `-1` when `b64url_len % 4 == 1`.

- ABI: `rdi = b64url_len` (`0..max_input_bytes`) -> `rax = decoded_len` (`-1` or `0..max_input_bytes`).
- Edge cases: `0` -> `0`; `1` -> `-1`; `2` -> `1`; `3` -> `2`; `4` -> `3`; `5` -> `-1`; `6` -> `4`; `20` -> `15`; `43` -> `32` (SHA-256 signature!).

## arm64

Compute the exact decoded byte length of an unpadded RFC 4648 §5 Base64URL string of length `b64url_len` (`0..max_input_bytes`), returning `-1` when `b64url_len % 4 == 1`.

- ABI: `x0 = b64url_len` (`0..max_input_bytes`) -> `x0 = decoded_len` (`-1` or `0..max_input_bytes`).
- Edge cases: `0` -> `0`; `1` -> `-1`; `2` -> `1`; `3` -> `2`; `4` -> `3`; `5` -> `-1`; `6` -> `4`; `20` -> `15`; `43` -> `32` (SHA-256 signature!).
