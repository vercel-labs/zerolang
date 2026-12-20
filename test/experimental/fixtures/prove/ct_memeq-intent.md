# crypto/ct_memeq

## Behavior

Compares `a[0 .. len - 1]` and `b[0 .. len - 1]` in constant time with respect to the bytes of `a` and `b`.
Returns `1` when all `len` bytes match and `0` when at least one byte differs.

## Secrets and Erasure

- Secret inputs: pointed-to bytes of `a` (`scope: "pointee"`) and `b` (`scope: "pointee"`).
- Public inputs: pointer addresses `a`, `b`, and length `len`.
- Secret return: `equal` (`u64` in `{0, 1}` in `rax`).
- Erasure: all non-return scratch registers (`rcx`, `r8`, `r9`, `r10`) and all six status flags (`cf`, `zf`, `sf`, `of`, `pf`, `af`) are erased to public values before `ret`.

## Edge-case rulings

- `len == 0`: performs zero loads on `a` and `b` and returns `1`.
- Identical or overlapping buffers `a` and `b` are valid.
- Unaligned pointers are supported (`align: 1`).
- Code size is 55 bytes with zero stack allocation (`stack_bytes: 0`).
