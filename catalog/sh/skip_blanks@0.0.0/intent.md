# sh/skip_blanks@0.0.0

## x86_64

Return the byte offset (`0..len`) of the first byte in `[buf, buf + len)` that is not a POSIX `<blank>` (`SP` `0x20` or `HT` `0x09`), or `len` if all bytes are blanks.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`0..profile.max_input_bytes`).

## arm64

Skip leading SP/HT bytes in `[buf, buf + len)` -> `0..len`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`0..profile.max_input_bytes`).

## wasm32

Skip leading SP/HT bytes in `[buf, buf + len)` -> `0..len`.
