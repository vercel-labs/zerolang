# core-arm64/memchr@0.0.0

## Behavior

Scans `buf[0 .. len-1]` (`x0`, `x1`) left to right for the first occurrence of `(uint8_t)byte` (`w2[7:0]`).
Returns a pointer `&buf[i]` in `x0` if found, or `0` (NULL) if absent.

## Edge-case rulings

- `len == 0`: performs zero memory reads and returns `0`.
- Duplicate matches: returns a pointer to the first matching byte.
- NUL byte (`0x00`) and high-bit bytes (`0x80..0xff`) are matched like any other byte.
- Bytes past `buf[len-1]` are never read.
- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = byte` -> `x0 = found | 0`. Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.

## Resource limits

- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Scan length: `0 <= len <= profile.max_input_bytes` (4096 in v1).
