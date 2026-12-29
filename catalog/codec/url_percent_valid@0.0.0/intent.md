# codec/url_percent_valid@0.0.0

## x86_64

Return `1` if every `'%'` escape in `[buf, buf + len)` is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986 percent-encoding), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.

## arm64

## Behavior

Return `1` if every `'%'` escape in `[buf, buf + len)` (`x0`, `x1`) is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986), else `0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 100 bytes (zerolang-leaf-arm64-v1).
- Stack depth: 0 bytes.
- Parity counterpart of `codec/url_percent_valid@0.0.0`.

## wasm32

Return `1` if every `'%'` escape in `[buf, buf + len)` is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986), else `0`.

- Export: `url_percent_valid` with signature `(i32 buf, i32 len) -> i32 valid` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `codec/url_percent_valid@0.0.0`.
