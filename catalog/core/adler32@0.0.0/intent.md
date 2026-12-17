# core/adler32@0.0.0

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `buf[0 .. len-1]` starting from `seed`.

## Behavior

- Pass `seed = 1` for a fresh checksum, or pass a prior Adler-32 result to stream across chunks.
- On `len == 0`, returns `seed` zero-extended to 64 bits without reading `buf`.
- Reduces both `s1` and `s2` modulo `65521` with branchless conditional subtraction (`lea` + `cmp` + `cmovae`), using zero `div` instructions.
