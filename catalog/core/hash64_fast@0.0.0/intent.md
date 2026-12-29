# core/hash64_fast@0.0.0

## x86_64

Fast seeded non-cryptographic 64-bit hash designed for hash tables, processing 8 bytes per iteration with full 64-bit avalanche finalization.

## Behavior

- Uses odd multiplier `M = 0xc6a4a7935bd1e995` and shift `R = 47` (MurmurHash64A-family mixing).
- Initializes `h = (len * M) ^ seed`.
- Processes full 8-byte little-endian words `w`: `h = (h ^ w) * M; h = (h ^ (h >> 47)) * M`.
- Processes remaining `0..7` tail bytes `b`: `h = (h ^ b) * M`.
- Finalizes with two avalanche rounds: `h = (h ^ (h >> 47)) * M; h = h ^ (h >> 47)`.
- Returns `h` in `rax`.

## Edge cases and rulings

- Empty input (`len == 0`) does not dereference `buf` and still runs the finalizer on `seed`.
- Distinct lengths of zero bytes (`""`, `"\x00"`, `"\x00\x00"`, `"\x00"*8`) produce distinct hashes because length is mixed into initial state.
- Unaligned 8-byte loads are used (legal on x86-64, `align: 1`).
- Non-cryptographic hash; suitable for hash tables, not resistant to cryptographic attacks.

## Limits

- `contract.json` declares the full 64-bit range as `"profile.max_u64"` for `seed` and `hash`; the machine code operates on full 64-bit values `[0, 2^64 - 1]`. A caller model that cannot represent that range must treat `hash` as unknown rather than bounded.

## arm64

## Behavior

Computes the MurmurHash64A-family 64-bit seeded hash (`M = 0xc6a4a7935bd1e995`, `R = 47`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`x2`), processing 8-byte little-endian words then tail bytes and two avalanche rounds.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `x2 = seed` -> `x0 = hash`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 124 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/hash64_fast@0.0.0`.

## wasm32

Computes the MurmurHash64A-family 64-bit seeded hash (`M = 0xc6a4a7935bd1e995`, `R = 47`) over `[buf, buf + len)` starting from `seed`.

- Export: `hash64_fast` with signature `(i32 buf, i32 len, i64 seed) -> i64 hash` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` within the 65536-byte linear memory page with `len <= 4096`. If `len > 4096` or `buf + len > 65536` (including wrap), returns `0` without reading out of bounds.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/hash64_fast@0.0.0`.
