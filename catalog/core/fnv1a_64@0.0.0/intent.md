# core/fnv1a_64@0.0.0

## x86_64

Computes the seeded 64-bit FNV-1a hash over `buf[0 .. len-1]`.

## Behavior

- Starts from `hash = seed` (pass `0xcbf29ce484222325` for standard FNV-1a 64-bit offset basis, or a prior hash for streaming).
- For each byte `b` in `buf[0 .. len-1]`: `hash = ((hash ^ b) * 0x00000100000001b3) mod 2^64`.
- Returns `hash` in `rax`. For `len == 0`, returns `seed` without dereferencing `buf`.

## Edge cases and rulings

- Empty input (`len == 0`) returns `seed` unchanged.
- All 256 byte values including `0x00` and `0xff` are hashed as unsigned bytes.
- Non-cryptographic hash; do not use for security-sensitive authentication.

## Limits

- Verified leaf profile bounds `0 <= len <= profile.max_input_bytes`.
- `contract.json` declares the full 64-bit range as `"profile.max_u64"` for `seed` and `hash`; the v1 schema restricts literal bounds to exact JS safe integers, and the machine code operates on full 64-bit values `[0, 2^64 - 1]`. A caller model that cannot represent that range must treat `hash` as unknown rather than bounded.

## arm64

## Behavior

Computes the seeded 64-bit FNV-1a hash (`prime = 0x00000100000001b3`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`x2`), returning the 64-bit hash in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `x2 = seed` -> `x0 = hash`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 52 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/fnv1a_64@0.0.0`.

## wasm32

Computes the seeded 64-bit FNV-1a hash (`prime = 0x00000100000001b3`) over `[buf, buf + len)` starting from `seed`.

- Export: `fnv1a_64` with signature `(i32 buf, i32 len, i64 seed) -> i64 hash` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/fnv1a_64@0.0.0`.
