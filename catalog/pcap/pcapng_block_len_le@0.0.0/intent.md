# pcap/pcapng_block_len_le@0.0.0

## x86_64

Read and validate the little-endian 32-bit PCAPng `block_total_length` at `buf[4..8)` when `len >= 12`: returns `blen` iff `blen >= 12`, `(blen & 3) == 0` (32-bit aligned per PCAPng §3.1), and `blen <= len`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = blen` (`-1 | 12..4294967295`).

## arm64

Read and validate the little-endian 32-bit PCAPng `block_total_length` at `buf[4..8)` when `len >= 12`: returns `blen` iff `blen >= 12`, `(blen & 3) == 0`, and `blen <= len`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = blen` (`-1 | 12..4294967295`).

## wasm32

Read and validate the little-endian 32-bit PCAPng `block_total_length` at `buf[4..8)` when `len >= 12` and within 64 KiB linear memory, else `-1`.
