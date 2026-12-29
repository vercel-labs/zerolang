# sqlite/page_size_from_hdr@0.0.0

## x86_64

Read and validate the SQLite 3 §1.3.2 big-endian 16-bit page size at `buf[16..18]` from a valid 100-byte SQLite 3 header (decoding raw `1` as `65536`, and requiring powers of two in `512..32768` otherwise), or return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ps` (`-1` or `512..65536`).
- Edge cases: `<100` bytes or bad magic -> `-1`; raw `0x0001` -> `65536`; raw `4096` -> `4096`; raw `512` -> `512`; raw `3000` or `256` -> `-1`.

## arm64

Read and validate the SQLite 3 §1.3.2 big-endian 16-bit page size at `buf[16..18]` from a valid 100-byte SQLite 3 header (decoding raw `1` as `65536`, and requiring powers of two in `512..32768` otherwise), or return `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ps` (`-1` or `512..65536`).
- Edge cases: `<100` bytes or bad magic -> `-1`; raw `0x0001` -> `65536`; raw `4096` -> `4096`; raw `512` -> `512`; raw `3000` or `256` -> `-1`.
