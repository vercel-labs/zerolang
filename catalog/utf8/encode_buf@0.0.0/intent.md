# utf8/encode_buf@0.0.0

## x86_64

Encodes `floor(src_bytes / 4)` unsigned 32-bit little-endian Unicode scalar values from `src[0..src_bytes-1]` into RFC 3629 UTF-8 bytes in `dst`, returning total bytes written or `-1` if any code point is a UTF-16 surrogate (`U+D800..U+DFFF`) or exceeds `U+10FFFF`.

- Nested bounded loop (`max_iterations = src_bytes`), 16 stack bytes for saved `rbx`/`rbp`.
- Requires `dst` (span `src_bytes`, align 1) and `src` (span `src_bytes`, align 4) to be disjoint.

## arm64

Encodes `floor(src_bytes / 4)` unsigned 32-bit little-endian Unicode scalar values from `src[0..src_bytes-1]` into RFC 3629 UTF-8 bytes in `dst`, returning total bytes written or `-1` if any code point is a UTF-16 surrogate (`U+D800..U+DFFF`) or exceeds `U+10FFFF`.

- Bounded loop (`max_iterations = src_bytes`), zero stack bytes, zero callee-saved registers modified.
- Requires `dst` (span `src_bytes`, align 1) and `src` (span `src_bytes`, align 4) to be disjoint.
