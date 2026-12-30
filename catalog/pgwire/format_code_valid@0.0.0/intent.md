# pgwire/format_code_valid@0.0.0

## x86_64

Return `1` if `code` (`0..65535`) is a valid PostgreSQL §55.7 parameter/column format code (`0` text or `1` binary), else `0`.

- ABI: `rdi = code` (`0..65535`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` if `code <= 1`, else `0`.

- ABI: `x0 = code` (`0..65535`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` if unsigned `code <= 1`, else `0`.
