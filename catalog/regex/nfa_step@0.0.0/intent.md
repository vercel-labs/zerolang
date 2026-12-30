# regex/nfa_step@0.0.0

## x86_64

Advance a 64-bit active Thompson NFA state bitmask `cur_mask` by one input byte `ch` (`0..255`) over an 8-byte-per-state program `[prog, prog + n_states * 8)` (`1 <= n_states <= 64`). Evaluates active consuming states: `1=CHAR` (`arg0`, optional ASCII case-folding when `flags & 1`), `2=ANY` (any byte except `'\n'`, or any byte when `arg0 != 0`), `3=RANGE` (`arg0 <= c <= arg1`, with `c` lowercased when `flags & 1`), and `4=CLASS` (`arg0`: `0=\d, 1=\D, 2=\w, 3=\W, 4=\s, 5=\S`), setting bit `out0` in `next_mask` for every matching transition with `out0 < n_states`. Returns `0` if `n_states == 0`, `n_states > 64`, or `ch > 255`.

- ABI: `rdi = prog` (read, span `n_states * 8`), `rsi = n_states` (`0..64`), `rdx = cur_mask` (`u64`), `rcx = ch` (`0..255`) -> `rax = next_mask` (`u64`).

## arm64

Advance a 64-bit Thompson NFA active state mask by one byte `ch`.

- ABI: `x0 = prog` (read, span `x1 * 8`), `x1 = n_states` (`0..64`), `x2 = cur_mask` (`u64`), `x3 = ch` (`0..255`) -> `x0 = next_mask` (`u64`).

## wasm32

Advance a 64-bit Thompson NFA active state mask by one byte `ch`.

- ABI: `(prog: i32, n_states: i32, cur_mask: i64, ch: i32) -> next_mask: i64`.
