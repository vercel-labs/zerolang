# log/hdr_bucket_idx@0.0.0

## x86_64

Compute the HDR (High Dynamic Range) logarithmic-linear histogram bucket index for an unsigned 64-bit sample `value` with `sig_bits` sub-bucket precision bits (`1..8`). Returns `0..14591`, or `-1` if `sig_bits < 1 || sig_bits > 8`.

- Formula: for `value < (2 << sig_bits)`, bucket is `value`; otherwise `shift = floor(log2(value)) - sig_bits`, bucket is `(shift << sig_bits) + (value >> shift)`.
- ABI: `rdi = value` (`u64`), `rsi = sig_bits` (`u64`) -> `rax = bucket` (`i64`, `-1..16383`).

## arm64

Same HDR histogram bucket index computation.

- ABI: `x0 = value` (`u64`), `x1 = sig_bits` (`u64`) -> `x0 = bucket` (`i64`, `-1..16383`).

## wasm32

Same HDR histogram bucket index computation (O(1) via `i64.clz`).

- ABI: `export "hdr_bucket_idx" (value: i64, sig_bits: i64) -> i64` (`-1..16383`).
