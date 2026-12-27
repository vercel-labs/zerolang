# core-wasm/parse_i64_dec@0.0.0

Strictly parses optional `'+'`/`'-'` plus ASCII decimal digits from `[buf, buf + len)` into a signed 64-bit integer, writing `val` (`i64` LE at `out_ptr+0`) and `consumed` (`i32` LE at `out_ptr+8`) and returning `status` (`0=OK, 1=EMPTY, 2=INVALID, 3=OVERFLOW`).

- Export: `parse_i64_dec` with signature `(i32 buf, i32 len, i32 out_ptr) -> i32 status` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any in-bounds `[buf, buf + len)` and `[out_ptr, out_ptr + 12)` within the 65536-byte linear memory page with `len <= 4096`. If out of range, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `core/parse_i64_dec@0.0.0`.
