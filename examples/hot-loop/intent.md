# Adler-32 checksum (AVX2 leaf)

Compute the RFC 1950 Adler-32 checksum over a byte buffer of `0..4096` bytes (the statically verified `zerolang-avx2-v1` input bound). Hosts processing larger buffers chunk into `<= 4096`-byte calls and combine chunk checksums with RFC 1950 `adler32_combine`.

## Signature

- Target: `linux-x86_64`, profile `zerolang-avx2-v1`
- ABI: `rdi` = pointer to input bytes, `rsi` = byte length (`0..4096`), `rax` = 32-bit checksum `(s2 << 16) | s1`
- Preserves all callee-saved registers (`rbx`, `rbp`, `r12`–`r15`, `rsp`) and ends with `vzeroupper` and `ret`

## Rules

- Start with `s1 = 1` and `s2 = 0`.
- For each byte `b` in order: `s1 = (s1 + b) mod 65521` and `s2 = (s2 + s1) mod 65521`.
- Return `(s2 << 16) | s1` zero-extended in `rax`.
- Empty input returns `1`. `"a"` returns `0x00620062`. `"abc"` returns `0x024d0127`. `"Wikipedia"` returns `0x11e60398`.
