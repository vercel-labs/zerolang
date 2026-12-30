# pcap/pkt_caplen_le@0.0.0

## x86_64

Read the little-endian 32-bit captured packet length (`incl_len`/`caplen`) at `buf[8..12)` from a 16-byte classic PCAP packet record header when `len >= 16`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = caplen` (`-1 | 0..4294967295`).

## arm64

Read the little-endian 32-bit captured packet length at `buf[8..12)` from a 16-byte classic PCAP packet record header when `len >= 16`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = caplen` (`-1 | 0..4294967295`).

## wasm32

Read the little-endian 32-bit captured packet length at `buf[8..12)` as unsigned `i64` when `len >= 16` and within 64 KiB linear memory, else `-1`.
