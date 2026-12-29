# json/is_literal@0.0.0

## x86_64

Match an exact RFC 8259 keyword literal at the start of `[buf, buf + len)` followed by EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`): returns `1` for `true`, `2` for `false`, `3` for `null`, or `0` otherwise.

## arm64

Match an exact RFC 8259 keyword literal at the start of `[buf, buf + len)` followed by EOF or a JSON delimiter (` `, `\t`, `\n`, `\r`, `,`, `}`, `]`, `:`): returns `1` for `true`, `2` for `false`, `3` for `null`, or `0` otherwise.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `literal_kind`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 204 bytes.
- Parity counterpart of `json/is_literal@0.0.0`.

## wasm32

Match an exact RFC 8259 keyword literal at `[buf, buf + len)` followed by EOF or a JSON delimiter: `1` (`true`), `2` (`false`), `3` (`null`), or `0`.

- Export: `is_literal` with signature `(i32 buf, i32 len) -> i32 literal_kind` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/is_literal@0.0.0`.
