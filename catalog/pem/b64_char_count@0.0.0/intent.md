# pem/b64_char_count@0.0.0

## x86_64

Count Base64 alphabet and padding bytes (`[A-Za-z0-9+/=]`) in `[buf, buf + len)`, skipping whitespace and any non-Base64 bytes.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = count` (`0..profile.max_input_bytes`).

## arm64

Count Base64 `[A-Za-z0-9+/=]` bytes in `[buf, buf + len)`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = count` (`0..profile.max_input_bytes`).

## wasm32

Count Base64 `[A-Za-z0-9+/=]` bytes in `[buf, buf + len)`.
