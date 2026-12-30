# pcap/pkt_origlen_le@0.0.0

## x86_64

Read the little-endian 32-bit original packet length (`orig_len`) at `buf[12..16)` from a 16-byte classic PCAP packet record header when `len >= 16`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = origlen` (`-1 | 0..4294967295`).

## arm64

Read the little-endian 32-bit original packet length at `buf[12..16)` from a 16-byte classic PCAP packet record header when `len >= 16`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = origlen` (`-1 | 0..4294967295`).

## wasm32

Read the little-endian 32-bit original packet length at `buf[12..16)` as unsigned `i64` when `len >= 16` and within 64 KiB linear memory, else `-1`.
