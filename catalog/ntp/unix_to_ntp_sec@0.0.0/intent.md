# ntp/unix_to_ntp_sec@0.0.0

## x86_64

Convert Unix epoch seconds (`1970-01-01`) to RFC 5905 NTP seconds (`1900-01-01`): `(unix_sec + 2208988800) mod 2^64`.

- ABI: `rdi = unix_sec` (`u64`) -> `rax = ntp_sec` (`u64`).

## arm64

- ABI: `x0 = unix_sec` -> `x0 = ntp_sec`.

## wasm32

- ABI: `(unix_sec: i64) -> ntp_sec: i64`.
