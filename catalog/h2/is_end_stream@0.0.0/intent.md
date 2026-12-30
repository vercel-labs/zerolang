# h2/is_end_stream@0.0.0

## x86_64

Return `1` if the 9-byte HTTP/2 frame header at `[hdr, hdr + len)` carries `END_STREAM` (`0x01`) on a frame type that defines it (`DATA` `0x00` or `HEADERS` `0x01`, RFC 9113 §6.1–6.2), else `0`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = end_stream` (`0 | 1`).

## arm64

Return `1` iff `len >= 9`, `hdr[3]` is `0` or `1`, and `(hdr[4] & 1) != 0`, else `0`.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = end_stream` (`0 | 1`).

## wasm32

Return `1` iff `len >= 9`, `hdr[3] <= 1`, and `(hdr[4] & 1) != 0`, else `0`.
