# utf8-arm64/decode_buf@0.0.0

Decodes an entire RFC 3629 UTF-8 byte buffer `src[0..len-1]` into 32-bit little-endian Unicode scalar values written to `dst`, returning the number of decoded scalars or `-1` on any invalid UTF-8 sequence.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Rejects overlong sequences, UTF-16 surrogates (`U+D800..U+DFFF`), code points above `U+10FFFF`, stray continuation bytes, and truncated trailing sequences.
