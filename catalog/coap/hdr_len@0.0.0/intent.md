# coap/hdr_len@0.0.0

## x86_64

Validate a 4-byte RFC 7252 §3 CoAP header `[buf, buf + len)` (`len >= 4`, version == `1`, `tkl <= 8`, and if `code == 0` Empty message then `tkl == 0`) and return fixed header + token byte length `4 + tkl` (`4..12`), or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = hlen` (`-1` or `4..12`).
- Edge cases: `<4` bytes -> `-1`; Empty ACK `60 00 12 34` -> `4`; Empty with nonzero TKL `61 00 12 34` -> `-1`; GET with 8B token `48 01 ...` -> `12`; version != 1 or `tkl=9` -> `-1`.

## arm64

Validate a 4-byte RFC 7252 §3 CoAP header `[buf, buf + len)` (`len >= 4`, version == `1`, `tkl <= 8`, and if `code == 0` Empty message then `tkl == 0`) and return fixed header + token byte length `4 + tkl` (`4..12`), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = hlen` (`-1` or `4..12`).
- Edge cases: `<4` bytes -> `-1`; Empty ACK `60 00 12 34` -> `4`; Empty with nonzero TKL `61 00 12 34` -> `-1`; GET with 8B token `48 01 ...` -> `12`; version != 1 or `tkl=9` -> `-1`.
