# compress/deflate_stored_encode@0.0.0

## x86_64

Encode `[src, src + src_len)` (`src_len <= 4091`) into a final RFC 1951 §3.2.4 stored DEFLATE block (`0x01`, `u16le(LEN)`, `u16le(~LEN)`, payload bytes) in disjoint `[dst, dst + src_len + 5)`. Returns `src_len + 5`.

## arm64

Encode `[src, src + src_len)` (`src_len <= 4091`) into a final RFC 1951 §3.2.4 stored DEFLATE block (`0x01`, `u16le(LEN)`, `u16le(~LEN)`, payload bytes) in disjoint `[dst, dst + src_len + 5)`. Returns `src_len + 5`.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `dst`, `x1` = `src`, `x2` = `src_len` -> `x0` = `out_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 80 bytes.
- Parity counterpart of `compress/deflate_stored_encode@0.0.0`.

## wasm32

Encode `[src, src + src_len)` (`src_len <= 4091`) into a final RFC 1951 §3.2.4 stored DEFLATE block in disjoint `[dst, dst + src_len + 5)`, returning `src_len + 5` or `-1` on out-of-range inputs.

- Export: `deflate_stored_encode` with signature `(i32 dst, i32 src, i32 src_len) -> i32 out_len` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `src_len <= 4091` with `[src, src + src_len)` and `[dst, dst + src_len + 5)` inside `[0, 65536]`. Out-of-range inputs perform zero writes and fail closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `compress/deflate_stored_encode@0.0.0`.
