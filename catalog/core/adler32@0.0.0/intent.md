# core/adler32@0.0.0

## x86_64

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `buf[0 .. len-1]` starting from `seed`.

## Behavior

- Pass `seed = 1` for a fresh checksum, or pass a prior Adler-32 result to stream across chunks.
- On `len == 0`, returns `seed` zero-extended to 64 bits without reading `buf`.
- Reduces both `s1` and `s2` modulo `65521` with branchless conditional subtraction (`lea` + `cmp` + `cmovae`), using zero `div` instructions.

## arm64

## Behavior

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`w2`), returning the 32-bit checksum zero-extended in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = seed` -> `x0 = adler` (`0..0xffffffff`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 116 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/adler32@0.0.0`.

## wasm32

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `[buf, buf + len)` starting from `seed`, reducing both initial seed halves modulo `65521` on non-empty input.

- Export: `adler32` with signature `(i32 buf, i32 len, i32 seed) -> i32 adler` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`). Returns `seed` unchanged on `len == 0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/adler32@0.0.0`.
