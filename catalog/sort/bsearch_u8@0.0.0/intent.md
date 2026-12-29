# sort/bsearch_u8@0.0.0

## x86_64

Overflow-safe `O(log N)` binary search over sorted unsigned bytes `[buf, buf + len)`, returning an index where `buf[index] == target`, or `-1` if absent.

- ABI: `rdi = buf`, `rsi = len (<= 65536)`, `rdx = target (u8)` -> `rax = index (-1 | 0..len-1)`.

## arm64

Overflow-safe `O(log N)` binary search over sorted unsigned bytes `[buf, buf + len)`, returning an index where `buf[index] == target`, or `-1` if absent.

- ABI: `x0 = buf`, `x1 = len (<= 65536)`, `x2 = target (u8)` -> `x0 = index (-1 | 0..len-1)`.

## wasm32

Overflow-safe `O(log N)` binary search over sorted unsigned bytes `[buf, buf + len)`, returning an index where `buf[index] == target` or `-1` if absent.

- Export: `bsearch_u8` with signature `(i32 buf, i32 len, i32 target) -> i32 index` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `sort/bsearch_u8@0.0.0`.
