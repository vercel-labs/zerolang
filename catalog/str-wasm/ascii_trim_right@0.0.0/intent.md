# str-wasm/ascii_trim_right

Return the trimmed length of `[buf, buf + len)` after removing trailing ASCII whitespace (`' '` `0x20` and `0x09..0x0D`).

- ABI: `(i32 buf, i32 len) -> i32 trimmed_len` (WebAssembly32 linear memory).
