# Intent: Full Precedence Integer Calculator (v2)

Evaluates an arithmetic expression over signed 64-bit integers from `stdin` (up to 4096 bytes) under `zerolang-func-v2` and returns the result as a signed 64-bit integer.

## Behavior
- Parses decimal integers (`0`..`9`), `+`, `-`, `*`, `/`, `%`, unary `-`, and nested parentheses `(` `)` up to 4 levels deep.
- Respects standard operator precedence: `*`, `/`, `%` bind tighter than `+`, `-`.
- Safe division and modulo: dividing or taking modulo by `0` returns `0`; `INT64_MIN / -1` returns `INT64_MIN` and `INT64_MIN % -1` returns `0`.
- Ignores whitespace and any other characters.
- Empty input returns `0`.

## Non-goals
- Floating-point numbers are out of scope.
- Nesting beyond 4 parentheses levels is ignored rather than crashing.

## Resource limits
- Profile: `zerolang-func-v2` (uses 1009 bytes of code, 200 bytes of stack).
- Single bounded loop (`0 <= rbx < len`), zero recursion, zero calls.
