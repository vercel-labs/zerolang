# timer/task_state_valid@0.0.0

## x86_64

Return `1` if `st` (`0..255`) is a valid step-reactor task-table state (`0`=free, `1`=ready, `2`=running, `3`=waiting, `4`=cancelling, `5`=done), else `0`.

- ABI: `rdi = st` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`, `3`, `5` -> `1`; `6`, `255` -> `0`.

## arm64

Return `1` if `st` (`0..255`) is a valid step-reactor task-table state (`0`=free, `1`=ready, `2`=running, `3`=waiting, `4`=cancelling, `5`=done), else `0`.

- ABI: `x0 = st` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`, `3`, `5` -> `1`; `6`, `255` -> `0`.

## wasm32

Return `1` if `st` (`0..255`) is a valid task-table state (`0..5`), else `0`.

- ABI: `(st: i32) -> valid: i32`.
