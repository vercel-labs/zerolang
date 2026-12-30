# pgwire/datarow_col_count@0.0.0

## x86_64

Validate a PostgreSQL §55.7 `DataRow` (`'D'`) message header at `[buf, buf + len)` (`len >= 7`, `buf[0] == 'D'`, big-endian `msg_len >= 6`) and return the big-endian 16-bit column count at `buf[5..7)` (`0..65535`), or `-1` if short/malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ncols` (`-1` or `0..65535`).

## arm64

Validate `'D'` DataRow header and decode big-endian u16 column count at `buf[5..7)`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ncols` (`-1` or `0..65535`).

## wasm32

Validate `'D'` DataRow header and decode big-endian u16 column count at `buf[5..7)`, or `-1`.
