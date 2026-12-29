# json/classify_token@0.0.0

## x86_64

Classify the first byte of `[buf, buf + len)` into a JSON token kind: `0` empty, `1` `{`, `2` `}`, `3` `[`, `4` `]`, `5` `"`, `6` number (`-` or `0`..`9`), `7` `t`, `8` `f`, `9` `n`, `10` `:`, `11` `,`, or `-1` for any other byte.

## arm64

Classify the first byte of `[buf, buf + len)` into a JSON token kind: `0` empty, `1` `{`, `2` `}`, `3` `[`, `4` `]`, `5` `"`, `6` number (`-` or `0`..`9`), `7` `t`, `8` `f`, `9` `n`, `10` `:`, `11` `,`, or `-1` for any other byte.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `kind`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 212 bytes.
- Parity counterpart of `json/classify_token@0.0.0`.

## wasm32

Classify the first byte of `[buf, buf + len)` into a JSON token kind (`0` empty, `1..11` punctuation/literal/number, or `-1` invalid).

- Export: `classify_token` with signature `(i32 buf, i32 len) -> i32 kind` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/classify_token@0.0.0`.
