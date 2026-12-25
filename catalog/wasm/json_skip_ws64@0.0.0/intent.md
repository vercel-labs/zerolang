# wasm/json_skip_ws64

Skip leading RFC 8259 JSON whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`) in `[buf, buf + len)` over Memory64 and return the 0-based `i64` offset of the first non-whitespace byte, or `len`. Pure `wasm64-core` parity for `json/skip_ws`.
