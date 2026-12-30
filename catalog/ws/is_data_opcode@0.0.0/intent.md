# ws/is_data_opcode@0.0.0

## x86_64

Return `1` if WebSocket opcode `op` (`0..15`) is a defined RFC 6455 §5.2 data frame opcode (`0` continuation, `1` text, `2` binary), else `0`.

- ABI: `rdi = op` (`0..15`) -> `rax = is_data` (`0 | 1`).

## arm64

Return `1` iff `op <= 2`, else `0`.

- ABI: `x0 = op` (`0..15`) -> `x0 = is_data` (`0 | 1`).

## wasm32

Return `1` iff `op <= 2`, else `0`.
