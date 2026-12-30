# h2/frame_flags_of@0.0.0

## x86_64

Extract the RFC 9113 §4.1 HTTP/2 frame flags byte (`hdr[4]`, `0..255`) from a complete 9-byte frame header at `[hdr, hdr + len)`, or return `-1` if `len < 9`.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = flags` (`-1` or `0..255`).

## arm64

Extract `hdr[4]` (`0..255`) from a `>= 9`-byte HTTP/2 frame header, or return `-1`.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = flags` (`-1` or `0..255`).

## wasm32

Extract `hdr[4]` (`0..255`) from a `>= 9`-byte HTTP/2 frame header, or return `-1`.
