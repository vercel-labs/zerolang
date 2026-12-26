# calc

Hand-authored `linux-x86_64` integer expression calculator (`zerolang-func-v2`, 1,009 bytes, 246 instructions, 200 stack bytes, zero catalog items).

## Features

- Signed 64-bit decimal integers with `+`, `-`, `*`, `/`, `%`, unary `-`, and nested parentheses up to 4 levels deep.
- Standard operator precedence (`*`, `/`, `%` bind tighter than `+`, `-`).
- Safe division and modulo: dividing or taking modulo by `0` returns `0`; `INT64_MIN / -1` returns `INT64_MIN` and `INT64_MIN % -1` returns `0`.
- Single bounded loop (`0 <= rbx < len`), zero recursion, zero calls, zero heap.

## Verification

```sh
zero verify-leaf --file examples/calc/src/x86_64/calc.hex --profile zerolang-func-v2 --json
zero lint --file examples/calc/src/x86_64/calc.hex --json
```
