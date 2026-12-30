# dns/is_nxdomain_resp@0.0.0

## x86_64

Return `1` if `[pkt, pkt + len)` begins with a 12-byte RFC 1035 §4.1.1 DNS response header with `RCODE == 3` (`NXDOMAIN`: `len >= 12`, `(pkt[2] & 0x80) != 0`, and `(pkt[3] & 0x0f) == 3`), else `0`.

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = is_nxdomain` (`0 | 1`).

## arm64

Return `1` iff `[pkt, pkt + len)` begins with a DNS `NXDOMAIN` response header, else `0`.

- ABI: `x0 = pkt` (readable, span `x1`), `x1 = len` -> `x0 = is_nxdomain` (`0 | 1`).

## wasm32

Return `1` iff `[pkt, pkt + len)` begins with a DNS `NXDOMAIN` response header, else `0`.
