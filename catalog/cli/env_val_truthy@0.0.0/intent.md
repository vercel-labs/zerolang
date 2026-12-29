# cli/env_val_truthy@0.0.0

## x86_64

Evaluate CLI environment-variable truthiness on `[val, val + len)`: return `0` for `""`, `"0"`, `"no"`, `"off"`, or `"false"` (ASCII case-insensitive), and `1` for any other non-empty setting.

- ABI: `rdi = val` (readable, span `rsi`), `rsi = len` -> `rax = truthy` (`0 | 1`).
- Edge cases: `""`, `"0"`, `"NO"`, `"Off"`, `"FALSE"` -> `0`; `"1"`, `"true"`, `"yes"`, `"debug"`, `"00"` -> `1`.

## arm64

Evaluate CLI environment-variable truthiness on `[val, val + len)`: return `0` for `""`, `"0"`, `"no"`, `"off"`, or `"false"` (ASCII case-insensitive), and `1` for any other non-empty setting.

- ABI: `x0 = val` (readable, span `x1`), `x1 = len` -> `x0 = truthy` (`0 | 1`).
- Edge cases: `""`, `"0"`, `"NO"`, `"Off"`, `"FALSE"` -> `0`; `"1"`, `"true"`, `"yes"`, `"debug"`, `"00"` -> `1`.
