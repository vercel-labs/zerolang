# h2/is_padded@0.0.0

## x86_64

Return `1` if the 9-byte HTTP/2 frame header at `[hdr, hdr + len)` carries `PADDED` (`0x08`) on a frame type that defines it (`DATA` `0x00`, `HEADERS` `0x01`, or `PUSH_PROMISE` `0x05`, RFC 9113 §6.1/6.2/6.6), else `0`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = padded` (`0 | 1`).

## arm64

Return `1` iff `len >= 9`, `hdr[3]` is `0`, `1`, or `5`, and `(hdr[4] & 8) != 0`, else `0`.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = padded` (`0 | 1`).

## wasm32

Return `1` iff `len >= 9`, `hdr[3]` in `{0, 1, 5}`, and `(hdr[4] & 8) != 0`, else `0`.
