# eth/frame_ethertype_be@0.0.0

## x86_64

Extract the big-endian `u16` Ethernet II EtherType (`>= 0x0600`) at `buf[12..14]` when `len >= 14`, returning `-1` for short frames or IEEE 802.3 length fields (`< 0x0600`).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = et` (`-1 | 1536..65535`).
- Edge cases: `<14` bytes -> `-1`; IPv4 (`0x0800`) -> `2048`; IPv6 (`0x86dd`) -> `34525`; `0x05ff` (`1535`, below Ethernet II threshold) -> `-1`.

## arm64

Extract the big-endian `u16` Ethernet II EtherType (`>= 0x0600`) at `buf[12..14]` when `len >= 14`, returning `-1` for short frames or IEEE 802.3 length fields (`< 0x0600`).

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = et` (`-1 | 1536..65535`).
- Edge cases: `<14` bytes -> `-1`; IPv4 (`0x0800`) -> `2048`; IPv6 (`0x86dd`) -> `34525`; `0x05ff` (`1535`, below Ethernet II threshold) -> `-1`.
