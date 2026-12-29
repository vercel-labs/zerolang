# compress/lz77_match_len@0.0.0

## x86_64

Compute the longest common byte-prefix length (`0..max_len`) between `[a, a + max_len)` and `[b, b + max_len)` (supporting overlapping LZ77 sliding-window spans).

## arm64

Compute the longest common byte-prefix length (`0..max_len`) between `[a, a + max_len)` and `[b, b + max_len)` (supporting overlapping LZ77 sliding-window spans).

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `a`, `x1` = `b`, `x2` = `max_len` -> `x0` = `match_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 52 bytes.
- Parity counterpart of `compress/lz77_match_len@0.0.0`.

## wasm32

Compute the longest common byte-prefix length (`0..max_len`) between `[a, a + max_len)` and `[b, b + max_len)` (including overlapping LZ77 spans).

- Export: `lz77_match_len` with signature `(i32 a, i32 b, i32 max_len) -> i32 match_len` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `max_len <= 4096` with `[a, a + max_len)` and `[b, b + max_len)` inside `[0, 65536]`. Out-of-range inputs return `0` without accessing memory.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `compress/lz77_match_len@0.0.0`.
