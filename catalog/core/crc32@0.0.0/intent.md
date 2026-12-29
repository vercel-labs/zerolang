# core/crc32@0.0.0

## x86_64

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `buf[0 .. len-1]` starting from `seed`.

## Behavior

- Pass `seed = 0` for a fresh checksum, or pass a previous CRC-32 result to stream across chunks.
- On `len == 0`, returns `seed` zero-extended to 64 bits without reading `buf`.
- Uses a branchless 8-iteration bitwise inner loop so no lookup table or `rodata.bin` is required.

## arm64

## Behavior

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`w2`), returning the 32-bit checksum zero-extended in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = seed` -> `x0 = crc` (`0..0xffffffff`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 92 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/crc32@0.0.0`.

## wasm32

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `[buf, buf + len)` starting from `seed`.

- Export: `crc32` with signature `(i32 buf, i32 len, i32 seed) -> i32 crc` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/crc32@0.0.0`.
