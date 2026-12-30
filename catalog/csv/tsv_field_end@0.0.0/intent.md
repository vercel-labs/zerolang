# csv/tsv_field_end@0.0.0

## x86_64

Return the byte offset (`0..len`) of the first TSV field delimiter (`'\t'` `0x09`, CR `0x0D`, or LF `0x0A`) in `[buf, buf + len)`, or `len` if none occurs.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`0..profile.max_input_bytes`).

## arm64

Return offset (`0..len`) of first `'\t'`, CR, or LF in `[buf, buf + len)`, else `len`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`0..profile.max_input_bytes`).

## wasm32

Return offset (`0..len`) of first `'\t'`, CR, or LF in `[buf, buf + len)`, else `len`.
