# h2/is_end_headers@0.0.0

## x86_64

Return `1` if the 9-byte HTTP/2 frame header at `[hdr, hdr + len)` carries `END_HEADERS` (`0x04`) on a frame type that defines it (`HEADERS` `0x01`, `PUSH_PROMISE` `0x05`, or `CONTINUATION` `0x09`, RFC 9113 §6.2/6.6/6.10), else `0`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = end_headers` (`0 | 1`).

## arm64

Return `1` iff `len >= 9`, `hdr[3]` is `1`, `5`, or `9`, and `(hdr[4] & 4) != 0`, else `0`.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = end_headers` (`0 | 1`).

## wasm32

Return `1` iff `len >= 9`, `hdr[3]` in `{1, 5, 9}`, and `(hdr[4] & 4) != 0`, else `0`.
