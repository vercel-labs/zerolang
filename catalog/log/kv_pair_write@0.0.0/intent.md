# log/kv_pair_write@0.0.0

## x86_64

Format one structured `logfmt` `key=val` (or `key="escaped_val"` when `val` is empty or contains `'='`, `'"'`, `'\\'`, or any byte outside `0x21..0x7E`, escaping `\"`, `\\`, `\n`, `\r`, `\t`) into `[out, out + out_cap)` disjoint from `key` and `val`. Fails closed returning `-1` without writing if `key` is invalid/empty or `out_cap` is insufficient.

- ABI: `rdi = key` (read, span `rsi`), `rsi = key_len`, `rdx = val` (read, span `rcx`), `rcx = val_len`, `r8 = out` (write, span `r9`), `r9 = out_cap` -> `rax = written` (`-1..out_cap`).

## arm64

Same atomic fail-closed `logfmt` pair encoder.

- ABI: `x0 = key`, `x1 = key_len`, `x2 = val`, `x3 = val_len`, `x4 = out`, `x5 = out_cap` -> `x0 = written` (`-1..out_cap`).

## wasm32

Same atomic fail-closed `logfmt` pair encoder.

- ABI: `export "kv_pair_write" (key: i32, key_len: i32, val: i32, val_len: i32, out: i32, out_cap: i32) -> i32`.
