# time/civil_from_days@0.0.0

## x86_64

Convert signed 64-bit days since `1970-01-01` (`-719528..1460250406`, covering proleptic Gregorian years `0..3999999`) to a 12-byte little-endian civil date `{ u32 year, u32 month, u32 day }` written to `out_civil`, using Howard Hinnant's era-shifted algorithm (exact inverse of `time/days_from_civil`). Returns `0` on success, or `-1` if `days` is out of range (leaving `out_civil` untouched).

- ABI: `rdi = days` (`i64`), `rsi = out_civil` (write, 12 bytes, align 4) -> `rax = status` (`0 | -1`).

## arm64

Convert signed days since `1970-01-01` to `{ u32 year, u32 month, u32 day }` (12 bytes LE) at `out_civil`.

- ABI: `x0 = days`, `x1 = out_civil` (write, 12 bytes, align 4) -> `x0 = status` (`0 | -1`).

## wasm32

Convert signed days since `1970-01-01` to `{ u32 year, u32 month, u32 day }` (12 bytes LE) at `out_civil`.

- ABI: `(days: i64, out_civil: i32) -> status: i32` (`0 | -1`).
