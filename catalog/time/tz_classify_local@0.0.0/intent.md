# time/tz_classify_local@0.0.0

## x86_64

Classify a signed 64-bit wall-clock timestamp `local_sec` around a DST transition at UTC instant `trans_utc` from `old_off` seconds to `new_off` seconds:
- `0`: before transition (unambiguous `old_off`)
- `1`: at or after transition (unambiguous `new_off`)
- `2`: spring-forward GAP (`new_off > old_off` and `trans_utc + old_off <= local_sec < trans_utc + new_off`, nonexistent wall-clock time)
- `3`: fall-back FOLD (`new_off < old_off` and `trans_utc + new_off <= local_sec < trans_utc + old_off`, ambiguous repeated wall-clock time)

- ABI: `rdi = local_sec`, `rsi = trans_utc`, `rdx = old_off`, `rcx = new_off` -> `rax = kind` (`0..3`).

## arm64

Classify a wall-clock timestamp around a DST transition (`0=before, 1=after, 2=gap, 3=fold`).

- ABI: `x0 = local_sec`, `x1 = trans_utc`, `x2 = old_off`, `x3 = new_off` -> `x0 = kind` (`0..3`).

## wasm32

Classify a wall-clock timestamp around a DST transition (`0=before, 1=after, 2=gap, 3=fold`).

- ABI: `(local_sec: i64, trans_utc: i64, old_off: i64, new_off: i64) -> kind: i32` (`0..3`).
