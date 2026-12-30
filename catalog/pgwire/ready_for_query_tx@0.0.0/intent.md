# pgwire/ready_for_query_tx@0.0.0

## x86_64

Validate a 6-byte PostgreSQL §55.7 `ReadyForQuery` message at `[buf, buf + len)` (`'Z'` + `00 00 00 05` + tx status byte) and return `1`=Idle(`'I'`), `2`=InTransaction(`'T'`), `3`=FailedTransaction(`'E'`), or `0` if short/malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = tx_kind` (`0..3`).

## arm64

Parse and validate a 6-byte `ReadyForQuery` message -> `1` (`'I'`), `2` (`'T'`), `3` (`'E'`), or `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = tx_kind` (`0..3`).

## wasm32

Parse and validate a 6-byte `ReadyForQuery` message -> `0..3`.
