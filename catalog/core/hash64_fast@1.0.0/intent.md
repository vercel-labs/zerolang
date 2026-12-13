# core/hash64_fast@1.0.0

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
