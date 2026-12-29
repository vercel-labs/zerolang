# h2/frame_len_u24@0.0.0

## x86_64

Decode the big-endian 24-bit RFC 9113 §4.1 HTTP/2 frame payload length (`buf[0..3]`, `0..16777215`) from a complete 9-byte frame header at `[buf, buf + len)`, or return `-1` if `len < 9`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = plen` (`-1` or `0..16777215`).
- Edge cases: `<9` bytes -> `-1`; `00 00 00 ...` -> `0`; `00 40 00 ...` (16384 default max frame) -> `16384`; `ff ff ff ...` -> `16777215`.

## arm64

Decode the big-endian 24-bit RFC 9113 §4.1 HTTP/2 frame payload length (`buf[0..3]`, `0..16777215`) from a complete 9-byte frame header at `[buf, buf + len)`, or return `-1` if `len < 9`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = plen` (`-1` or `0..16777215`).
- Edge cases: `<9` bytes -> `-1`; `00 00 00 ...` -> `0`; `00 40 00 ...` (16384 default max frame) -> `16384`; `ff ff ff ...` -> `16777215`.
