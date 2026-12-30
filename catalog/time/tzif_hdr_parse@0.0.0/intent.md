# time/tzif_hdr_parse@0.0.0

## x86_64

Parse and validate a 44-byte RFC 8536 TZif binary header from `[buf, buf + len)`. Checks `"TZif"` magic, version byte (`'\0' -> 1`, `'2' -> 2`, `'3' -> 3`), and RFC 8536 count invariants (`typecnt >= 1`, `isutcnt in {0, typecnt}`, `isstdcnt in {0, typecnt}`). Writes the six counts `[isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt]` as little-endian `u32` (24 bytes) to `out_hdr` and returns version `1`, `2`, or `3`, or `-1` on invalid input (leaving `out_hdr` untouched).

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = out_hdr` (write, 24 bytes, align 4) -> `rax = version` (`-1`, `1`, `2`, or `3`).

## arm64

Parse and validate a 44-byte RFC 8536 TZif header, writing six `u32` LE counts to `out_hdr`.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = out_hdr` (write, 24 bytes, align 4) -> `x0 = version`.

## wasm32

Parse and validate a 44-byte RFC 8536 TZif header, writing six `u32` LE counts to `out_hdr`.

- ABI: `(buf: i32, len: i32, out_hdr: i32) -> version: i32`.
