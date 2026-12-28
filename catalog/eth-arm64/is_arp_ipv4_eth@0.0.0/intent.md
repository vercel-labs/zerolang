# eth-arm64/is_arp_ipv4_eth@0.0.0

Return `1` if `len >= 28` and `buf` is an RFC 826 Ethernet/IPv4 ARP Request or Reply (`htype == 1`, `ptype == 0x0800`, `hlen == 6`, `plen == 4`, `oper` in `1..2`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `len=27`->`0`; request (`oper=1`) & reply (`oper=2`) -> `1`; RARP (`oper=3`), wrong `htype`/`ptype`/`hlen`/`plen` -> `0`.
