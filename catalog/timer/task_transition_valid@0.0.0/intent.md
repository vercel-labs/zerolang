# timer/task_transition_valid@0.0.0

## x86_64

Validate a step-reactor task-table state transition `(from, to)` over states `0=free, 1=ready, 2=running, 3=waiting, 4=cancelling, 5=done`.

- Legal edges: `0->1`, `1->{2,4}`, `2->{1,3,4,5}`, `3->{1,4}`, `4->5`, `5->0`.
- ABI: `rdi = from` (`0..255`), `rsi = to` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = from`, `x1 = to` -> `x0 = valid`.

## wasm32

- ABI: `(from: i32, to: i32) -> valid: i32`.
