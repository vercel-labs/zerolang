# ssh/pkt_total_len@0.0.0

## x86_64

Validate an RFC 4253 §6 5-byte SSH binary packet prefix `[buf, buf + len)` (`pkt_len` in `12..35000`, `pad_len` in `4..pkt_len-1`) and return the total wire packet length `pkt_len + 4` (`16..35004`, excluding MAC), or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `16..35004`).
- Edge cases: `<5` bytes -> `-1`; `pkt_len=12, pad=4` -> `16`; `pkt_len=35000, pad=8` -> `35004`; `pkt_len=35001` or `11` -> `-1`; `pad=3` or `pad>=pkt_len` -> `-1`.

## arm64

Validate an RFC 4253 §6 5-byte SSH binary packet prefix `[buf, buf + len)` (`pkt_len` in `12..35000`, `pad_len` in `4..pkt_len-1`) and return the total wire packet length `pkt_len + 4` (`16..35004`, excluding MAC), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `16..35004`).
- Edge cases: `<5` bytes -> `-1`; `pkt_len=12, pad=4` -> `16`; `pkt_len=35000, pad=8` -> `35004`; `pkt_len=35001` or `11` -> `-1`; `pad=3` or `pad>=pkt_len` -> `-1`.
