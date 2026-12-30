# riff/chunk_total_len@0.0.0

## x86_64

Read the little-endian 32-bit chunk payload size `dlen` at `buf[4..8]` from an 8-byte RIFF chunk header (`len >= 8`, `dlen <= 0x7ffffff0`) and return the word-aligned total chunk byte length `8 + ((dlen + 1) & ~1)`, or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `8..2147483640`).
- Edge cases: `<8` bytes -> `-1`; `"fmt "` with `dlen=16` -> `24`; odd `dlen=5` -> `14`; `dlen=0x7ffffff1` -> `-1`.

## arm64

Read the little-endian 32-bit chunk payload size `dlen` at `buf[4..8]` from an 8-byte RIFF chunk header (`len >= 8`, `dlen <= 0x7ffffff0`) and return the word-aligned total chunk byte length `8 + ((dlen + 1) & ~1)`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `8..2147483640`).
- Edge cases: `<8` bytes -> `-1`; `"fmt "` with `dlen=16` -> `24`; odd `dlen=5` -> `14`; `dlen=0x7ffffff1` -> `-1`.

## wasm32

Read LE u32 `dlen` at `buf[4..8]` (`len >= 8`, `dlen <= 0x7ffffff0`) and return `8 + ((dlen + 1) & ~1)`, else `-1`.

- ABI: `(buf: i32, len: i32) -> total: i32`.
