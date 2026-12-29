# pcap/is_pcapng_shb@0.0.0

## x86_64

Return `1` if `len >= 28` and `[buf, buf + len)` starts with a valid PCAPNG Section Header Block (`block_type = 0x0a0d0d0a` at `+0` and Byte-Order Magic `0x1a2b3c4d` LE or `0x4d3c2b1a` BE at `+8`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 27 bytes -> `0`; LE SHB -> `1`; BE SHB -> `1`; wrong BOM -> `0`; classic PCAP magic -> `0`.

## arm64

Return `1` if `len >= 28` and `[buf, buf + len)` starts with a valid PCAPNG Section Header Block (`block_type = 0x0a0d0d0a` at `+0` and Byte-Order Magic `0x1a2b3c4d` LE or `0x4d3c2b1a` BE at `+8`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 27 bytes -> `0`; LE SHB -> `1`; BE SHB -> `1`; wrong BOM -> `0`; classic PCAP magic -> `0`.
