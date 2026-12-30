# log/secret_mask_span@0.0.0

## x86_64

Copy `[src, src + src_len)` into disjoint `[out, out + out_cap)` while masking every byte except the last `keep_tail` bytes with `'*'` (`0x2A`). If `src_len <= keep_tail`, all `src_len` bytes are masked so short secrets never leak. Fails closed returning `-1` without writing if `out_cap < src_len`.

- ABI: `rdi = src` (read, span `rsi`), `rsi = src_len`, `rdx = keep_tail`, `rcx = out` (write, span `r8`), `r8 = out_cap` -> `rax = written` (`src_len` or `-1`).

## arm64

Same secret masking copy.

- ABI: `x0 = src`, `x1 = src_len`, `x2 = keep_tail`, `x3 = out`, `x4 = out_cap` -> `x0 = written` (`src_len` or `-1`).

## wasm32

Same secret masking copy.

- ABI: `export "secret_mask_span" (src: i32, src_len: i32, keep_tail: i32, out: i32, out_cap: i32) -> i32`.
