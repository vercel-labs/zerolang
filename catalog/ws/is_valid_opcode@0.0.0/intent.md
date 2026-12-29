# ws/is_valid_opcode@0.0.0

## x86_64

Return `1` if WebSocket opcode `op` (`0..15`) is a defined non-reserved RFC 6455 §5.2 opcode (`0`=cont, `1`=text, `2`=binary, `8`=close, `9`=ping, `10`=pong), else `0`.

- ABI: `rdi = op` (`0..15`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0, 1, 2, 8, 9, 10` -> `1`; reserved `3..7` and `11..15` -> `0`.

## arm64

Return `1` if WebSocket opcode `op` (`0..15`) is a defined non-reserved RFC 6455 §5.2 opcode (`0`=cont, `1`=text, `2`=binary, `8`=close, `9`=ping, `10`=pong), else `0`.

- ABI: `x0 = op` (`0..15`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0, 1, 2, 8, 9, 10` -> `1`; reserved `3..7` and `11..15` -> `0`.
