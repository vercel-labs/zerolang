# core/memchr@0.0.0

## x86_64

## Behavior

Scans `buf[0 .. len-1]` left to right for the first occurrence of `(uint8_t)byte` (`dl`).
Returns a pointer `&buf[i]` in `rax` if found, or `0` (NULL) if absent.

## Edge-case rulings

- Parameter order follows the zerolang catalog span convention (`rdi = buf`, `rsi = len`,
  `rdx = byte`), matching `zerolang-leaf-v1` so the routine self-verifies directly under `verify-leaf`.
- `len == 0`: performs zero reads and returns `0`.
- Multiple occurrences: always returns the pointer to the first (lowest-index) match.
- NUL byte (`0x00`) and high-bit bytes (`0x80..0xff`) are matched like any other byte.
- Bytes past `buf[len-1]` are never read.
- Input parameter registers (`rdi`, `rsi`, `rdx`) are preserved.

## Non-goals

- Returning an index (use `core/find_byte` for bounded index return with `max_param` propagation).
- SIMD or `repne scasb` encodings.

## Resource limits

- Code size: 28 bytes (<= 128-byte v1 range limit).
- Stack depth: 0 bytes.
- Scan length: `0 <= len <= profile.max_input_bytes` (4096 in v1).

## arm64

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

## wasm32

Scan `[buf, buf + len)` left to right for `(uint8_t)byte`, returning the linear-memory address `buf + i` when found or `0` when absent.

- Export: `memchr` with signature `(i32 buf, i32 len, i32 byte) -> i32 found` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/memchr@0.0.0`.
