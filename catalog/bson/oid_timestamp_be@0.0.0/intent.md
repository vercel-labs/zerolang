# bson/oid_timestamp_be@0.0.0

## x86_64

Extract the 32-bit big-endian Unix timestamp (`buf[0..4]`) from a 12-byte BSON ObjectId (`len >= 12`), returning `-1` if `len < 12`.

- ABI: `rdi = buf`, `rsi = len` (`0..65536`) -> `rax = ts` (`-1 | 0..4294967295`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = ts`.

## wasm32

- ABI: `(buf: i32, len: i32) -> ts: i64`.
