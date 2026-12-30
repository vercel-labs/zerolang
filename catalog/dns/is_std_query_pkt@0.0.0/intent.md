# dns/is_std_query_pkt@0.0.0

## x86_64

Return `1` if `[pkt, pkt + len)` begins with a valid 12-byte RFC 1035 §4.1.1 standard DNS query header (`len >= 12`, `QR == 0`, `OPCODE == 0`, i.e., `(pkt[2] & 0xf8) == 0`, and `QDCOUNT >= 1`), else `0`.

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = is_query` (`0 | 1`).

## arm64

Return `1` iff `[pkt, pkt + len)` begins with a valid standard DNS query header, else `0`.

- ABI: `x0 = pkt` (readable, span `x1`), `x1 = len` -> `x0 = is_query` (`0 | 1`).

## wasm32

Return `1` iff `[pkt, pkt + len)` begins with a valid standard DNS query header, else `0`.
