# regex/nfa_epsilon_close@0.0.0

## x86_64

Compute the full epsilon-closure of a 64-bit active state bitmask `mask` over an 8-byte-per-state Thompson NFA program `[prog, prog + n_states * 8)` (`1 <= n_states <= 64`). Follows `SPLIT` (opcode `5` -> `out0`, `out1`), `BOL` (opcode `6` -> `out0` when `anchor_flags & 1 != 0`), and `EOL` (opcode `7` -> `out0` when `anchor_flags & 2 != 0`) transitions to a fixed point, ignoring targets `>= n_states`. Returns `0` if `n_states == 0` or `n_states > 64`.

- ABI: `rdi = prog` (read, span `n_states * 8`), `rsi = n_states` (`0..64`), `rdx = mask` (`u64`), `rcx = anchor_flags` -> `rax = closed_mask` (`u64`).

## arm64

Compute the 64-bit Thompson NFA epsilon-closure over `SPLIT`, `BOL`, and `EOL` states.

- ABI: `x0 = prog` (read, span `x1 * 8`), `x1 = n_states` (`0..64`), `x2 = mask` (`u64`), `x3 = anchor_flags` -> `x0 = closed_mask` (`u64`).

## wasm32

Compute the 64-bit Thompson NFA epsilon-closure over `SPLIT`, `BOL`, and `EOL` states.

- ABI: `(prog: i32, n_states: i32, mask: i64, anchor_flags: i32) -> closed_mask: i64`.
