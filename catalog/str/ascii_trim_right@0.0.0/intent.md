# str/ascii_trim_right@0.0.0

## x86_64

Return the trimmed length of `[buf, buf + len)` after removing trailing ASCII whitespace (`' '` `0x20` and `0x09..0x0D`).

- ABI: `rdi = buf`, `rsi = len` -> `rax = trimmed_len (0..len)`.

## arm64

Return the trimmed length of `[buf, buf + len)` after removing trailing ASCII whitespace (`' '` `0x20` and `0x09..0x0D`).

- ABI: `x0 = buf`, `x1 = len` -> `x0 = trimmed_len (0..len)`.

## wasm32

Return the trimmed length of `[buf, buf + len)` after removing trailing ASCII whitespace (`' '` `0x20` and `0x09..0x0D`).

- ABI: `(i32 buf, i32 len) -> i32 trimmed_len` (WebAssembly32 linear memory).
