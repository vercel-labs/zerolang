# ws/is_control_opcode@0.0.0

## x86_64

Return `1` if WebSocket opcode `op` (`0..15`) is an RFC 6455 §5.5 control frame opcode (`op >= 8`, MSB set), else `0`.

- ABI: `rdi = op` (`0..15`) -> `rax = is_ctrl` (`0 | 1`).
- Edge cases: `0..7` -> `0`; `8` (Close), `9` (Ping), `10` (Pong), `15` -> `1`.

## arm64

Return `1` if WebSocket opcode `op` (`0..15`) is an RFC 6455 §5.5 control frame opcode (`op >= 8`, MSB set), else `0`.

- ABI: `x0 = op` (`0..15`) -> `x0 = is_ctrl` (`0 | 1`).
- Edge cases: `0..7` -> `0`; `8` (Close), `9` (Ping), `10` (Pong), `15` -> `1`.
