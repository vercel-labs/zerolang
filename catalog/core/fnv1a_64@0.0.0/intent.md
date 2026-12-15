# core/fnv1a_64@0.0.0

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
